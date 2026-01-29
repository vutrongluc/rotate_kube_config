Tạo cụm follow theo [docs quickstart capi infra provider docker](https://cluster-api.sigs.k8s.io/user/quick-start)

```bash
docker build  -t kind/create-kube-config:v1.0.0
kind load docker-image kind/create-kube-config:v1.0.0 --name kind
kubectl apply -f manifests/
```