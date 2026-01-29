package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	authv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
	"k8s.io/client-go/util/retry"
)

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func mustEnv(k string) string {
	v := os.Getenv(k)
	if v == "" {
		panic(fmt.Errorf("missing required env: %s", k))
	}
	return v
}

func kubeConfigFromBytes(kcfg []byte) (*rest.Config, *clientcmdapi.Config, error) {
	cfg, err := clientcmd.Load(kcfg)
	if err != nil {
		return nil, nil, err
	}
	restCfg, err := clientcmd.NewDefaultClientConfig(*cfg, &clientcmd.ConfigOverrides{}).ClientConfig()
	return restCfg, cfg, err
}

func ensureSA(ctx context.Context, client *kubernetes.Clientset, ns, name string, labels map[string]string) error {
	_, err := client.CoreV1().ServiceAccounts(ns).Get(ctx, name, meta.GetOptions{})
	if apierrors.IsNotFound(err) {
		_, err = client.CoreV1().ServiceAccounts(ns).Create(ctx, &corev1.ServiceAccount{
			ObjectMeta: meta.ObjectMeta{
				Name:   name,
				Labels: labels,
			},
		}, meta.CreateOptions{})
	}
	return err
}

func ensureCRB(ctx context.Context, client *kubernetes.Clientset, name, saNS, saName string, labels map[string]string) error {
	subject := rbacv1.Subject{Kind: "ServiceAccount", Name: saName, Namespace: saNS}

	// Create if not exists
	_, err := client.RbacV1().ClusterRoleBindings().Get(ctx, name, meta.GetOptions{})
	if apierrors.IsNotFound(err) {
		_, err = client.RbacV1().ClusterRoleBindings().Create(ctx, &rbacv1.ClusterRoleBinding{
			ObjectMeta: meta.ObjectMeta{
				Name:   name,
				Labels: labels,
			},
			RoleRef: rbacv1.RoleRef{
				APIGroup: "rbac.authorization.k8s.io",
				Kind:     "ClusterRole",
				Name:     "cluster-admin",
			},
			Subjects: []rbacv1.Subject{subject},
		}, meta.CreateOptions{})
		return err
	}
	if err != nil {
		return err
	}

	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		crb, err := client.RbacV1().ClusterRoleBindings().Get(ctx, name, meta.GetOptions{})
		if err != nil {
			return err
		}
		for _, s := range crb.Subjects {
			if s.Kind == "ServiceAccount" && s.Name == saName && s.Namespace == saNS {
				return nil
			}
		}
		crb.Subjects = append(crb.Subjects, subject)
		_, err = client.RbacV1().ClusterRoleBindings().Update(ctx, crb, meta.UpdateOptions{})
		return err
	})
}

func requestSAToken(ctx context.Context, client *kubernetes.Clientset, ns, saName string, ttl time.Duration) (string, error) {
	tr := &authv1.TokenRequest{
		Spec: authv1.TokenRequestSpec{
			ExpirationSeconds: func() *int64 {
				if ttl <= 0 {
					return nil
				}
				sec := int64(ttl.Seconds())
				return &sec
			}(),
		},
	}
	resp, err := client.CoreV1().ServiceAccounts(ns).CreateToken(ctx, saName, tr, meta.CreateOptions{})
	if err != nil {
		return "", err
	}
	return resp.Status.Token, nil
}

func buildKubeconfig(server string, caData []byte, userName, contextName, clusterName, token string) ([]byte, error) {
	cfg := clientcmdapi.NewConfig()
	cfg.Clusters = map[string]*clientcmdapi.Cluster{
		clusterName: {
			Server:                   server,
			CertificateAuthorityData: caData,
		},
	}
	cfg.AuthInfos = map[string]*clientcmdapi.AuthInfo{
		userName: {Token: token},
	}
	cfg.Contexts = map[string]*clientcmdapi.Context{
		contextName: {Cluster: clusterName, AuthInfo: userName},
	}
	cfg.CurrentContext = contextName
	return clientcmd.Write(*cfg)
}

func pickContextAndCluster(cfg *clientcmdapi.Config) (ctxName, clusterName, server string, caData []byte, _ error) {
	// Ưu tiên CurrentContext, fallback sang context đầu tiên
	ctxName = cfg.CurrentContext
	if ctxName == "" {
		for name := range cfg.Contexts {
			ctxName = name
			break
		}
	}
	if ctxName == "" {
		return "", "", "", nil, fmt.Errorf("workload kubeconfig has no contexts")
	}
	cRef := cfg.Contexts[ctxName].Cluster
	cl, ok := cfg.Clusters[cRef]
	if !ok {
		return "", "", "", nil, fmt.Errorf("cluster section %q not found", cRef)
	}
	if len(cl.CertificateAuthorityData) == 0 && cl.CertificateAuthority != "" {
		return "", "", "", nil, fmt.Errorf("CA is a file path; expected embedded CA data")
	}
	return ctxName, cRef, cl.Server, cl.CertificateAuthorityData, nil
}

func buildConfig() (*rest.Config, error) {
	// In-cluster first
	if cfg, err := rest.InClusterConfig(); err == nil {
		return cfg, nil
	}
	// Fallback for local dev (optional)
	kubeconfig := os.Getenv("KUBECONFIG")
	if kubeconfig == "" {
		return nil, fmt.Errorf("in-cluster config failed and KUBECONFIG not set")
	}
	return clientcmd.BuildConfigFromFlags("", kubeconfig)
}

func main() {
	rootCtx := context.Background()
	cfg, err := buildConfig()
	if err != nil {
		panic(err)
	}
	mgmtClient, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		panic(err)
	}

	clusterName := mustEnv("CLUSTER_NAME")
	clusterNS := getenv("CLUSTER_NAMESPACE", "default")
	outputSecretNS := getenv("OUTPUT_SECRET_NAMESPACE", "default")
	outputSecretName := getenv("OUTPUT_SECRET_NAME", fmt.Sprintf("%s-sa-kubeconfig", clusterName))

	saNS := getenv("SA_NAMESPACE", "kube-system")
	saName := getenv("SA_NAME", "capi-admin")
	cleanupOld := strings.ToLower(getenv("CLEANUP_OLD", "true")) == "true"
	tokenTTL := func() time.Duration {
		if v := getenv("TOKEN_TTL", "24h"); v != "" {
			d, _ := time.ParseDuration(v)
			if d > 0 {
				return d
			}
		}
		return 24 * time.Hour
	}()

	labelsCommon := map[string]string{
		"app":     "capi-admin-kubeconfig",
		"cluster": clusterName,
	}

	// Fetch workload kubeconfig from management
	{
		ctx, cancel := context.WithTimeout(rootCtx, 10*time.Second)
		defer cancel()

		kcfgSecretName := fmt.Sprintf("%s-kubeconfig", clusterName)
		ksec, err := mgmtClient.CoreV1().Secrets(clusterNS).Get(ctx, kcfgSecretName, meta.GetOptions{})
		if err != nil {
			panic(fmt.Errorf("get Secret %s/%s: %w", clusterNS, kcfgSecretName, err))
		}
		kcfgBytes, ok := ksec.Data["value"]
		if !ok || len(kcfgBytes) == 0 {
			panic("kubeconfig secret does not have key 'value'")
		}

		// Workload cluster client
		workloadRest, workloadCfg, err := kubeConfigFromBytes(kcfgBytes)
		if err != nil {
			panic(fmt.Errorf("parse workload kubeconfig: %w", err))
		}
		workloadClient, err := kubernetes.NewForConfig(workloadRest)
		if err != nil {
			panic(err)
		}

		// Gather server + CA
		_, clusterEntryName, server, caData, err := pickContextAndCluster(workloadCfg)
		if err != nil {
			panic(err)
		}

		//  Ensure SA + CRB, then request token
		{
			ctx, cancel := context.WithTimeout(rootCtx, 20*time.Second)
			defer cancel()

			if err := ensureSA(ctx, workloadClient, saNS, saName, labelsCommon); err != nil {
				panic(fmt.Errorf("ensure SA: %w", err))
			}
			crbName := fmt.Sprintf("%s-%s-admin", clusterName, saName)
			if err := ensureCRB(ctx, workloadClient, crbName, saNS, saName, labelsCommon); err != nil {
				panic(fmt.Errorf("ensure CRB: %w", err))
			}
		}

		// Request token via TokenRequest API
		var token string
		{
			ctx, cancel := context.WithTimeout(rootCtx, 10*time.Second)
			defer cancel()

			tok, err := requestSAToken(ctx, workloadClient, saNS, saName, tokenTTL)
			if err != nil {
				panic(fmt.Errorf("request SA token: %w", err))
			}
			token = tok
		}

		// Build kubeconfig (token user)
		userName := fmt.Sprintf("%s-%s", saName, "user")
		contextName := fmt.Sprintf("%s@%s", userName, clusterName)

		newKcfg, err := buildKubeconfig(server, caData, userName, contextName, clusterEntryName, token)
		if err != nil {
			panic(fmt.Errorf("build kubeconfig: %w", err))
		}

		// Store into management cluster as Secret (upsert)
		outLabels := map[string]string{
			"app":     "capi-admin-kubeconfig",
			"cluster": clusterName,
			"sa":      saName,
		}
		outSec := &corev1.Secret{
			ObjectMeta: meta.ObjectMeta{
				Name:      outputSecretName,
				Namespace: outputSecretNS,
				Labels:    outLabels,
			},
			Type: corev1.SecretTypeOpaque,
			Data: map[string][]byte{
				"kubeconfig": newKcfg,
			},
		}

		{
			ctx, cancel := context.WithTimeout(rootCtx, 10*time.Second)
			defer cancel()

			_, err = mgmtClient.CoreV1().Secrets(outputSecretNS).Create(ctx, outSec, meta.CreateOptions{})
			if apierrors.IsAlreadyExists(err) {
				retryErr := retry.RetryOnConflict(retry.DefaultRetry, func() error {
					exists, getErr := mgmtClient.CoreV1().Secrets(outputSecretNS).Get(ctx, outputSecretName, meta.GetOptions{})
					if getErr != nil {
						return getErr
					}
					exists.Labels = outLabels
					exists.Data = outSec.Data
					_, updErr := mgmtClient.CoreV1().Secrets(outputSecretNS).Update(ctx, exists, meta.UpdateOptions{})
					return updErr
				})
				if retryErr != nil {
					panic(fmt.Errorf("update output secret: %w", retryErr))
				}
			} else if err != nil {
				panic(fmt.Errorf("create output secret: %w", err))
			}
		}

		// Cleanup old resources (optional)
		if cleanupOld {
			selector := labels.SelectorFromSet(labelsCommon).String()

			// Workload: chỉ dọn CRB/SA cũ theo label; không tạo token secret nên bỏ phần Secret
			func() {
				ctx, cancel := context.WithTimeout(rootCtx, 20*time.Second)
				defer cancel()

				// CRBs
				crbs, _ := workloadClient.RbacV1().ClusterRoleBindings().List(ctx, meta.ListOptions{LabelSelector: selector})
				for _, rb := range crbs.Items {
					if rb.Name != fmt.Sprintf("%s-%s-admin", clusterName, saName) {
						_ = workloadClient.RbacV1().ClusterRoleBindings().Delete(ctx, rb.Name, meta.DeleteOptions{})
					}
				}
				// SAs
				sas, _ := workloadClient.CoreV1().ServiceAccounts(saNS).List(ctx, meta.ListOptions{LabelSelector: selector})
				for _, sa := range sas.Items {
					if sa.Name != saName {
						_ = workloadClient.CoreV1().ServiceAccounts(saNS).Delete(ctx, sa.Name, meta.DeleteOptions{})
					}
				}
			}()

			// Management: dọn các output secret cũ cùng label (giữ lại secret hiện tại)
			func() {
				ctx, cancel := context.WithTimeout(rootCtx, 10*time.Second)
				defer cancel()

				mSecs, _ := mgmtClient.CoreV1().Secrets(outputSecretNS).List(ctx, meta.ListOptions{LabelSelector: selector})
				for _, s := range mSecs.Items {
					if s.Name != outputSecretName {
						_ = mgmtClient.CoreV1().Secrets(outputSecretNS).Delete(ctx, s.Name, meta.DeleteOptions{})
					}
				}
			}()
		}

		fmt.Println("OK: generated kubeconfig Secret", types.NamespacedName{Namespace: outputSecretNS, Name: outputSecretName})
	}
}
