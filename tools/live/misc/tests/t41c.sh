echo "# 4. kubectl with the kubeconfig of az aks get-credentials"
python3 -c "import json,base64;open('/tmp/aks.kubeconfig','wb').write(base64.b64decode(json.load(open('/tmp/cred.json'))['kubeconfigs'][0]['value']))"
kubectl --kubeconfig /tmp/aks.kubeconfig get --raw /version 2>&1
