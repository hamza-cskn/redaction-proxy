C='curl -sS -m 10 -w \n[http-%{http_code}]\n'
AT=$(python3 -c "import json;print(json.load(open('/tmp/tok.json'))['access_token'])"); echo "access token in sandbox: $AT"
echo "# 2. az aks get-credentials: listClusterUserCredential"
$C -o /tmp/cred.json -X POST -H "Authorization: Bearer $AT" -H "Content-Length: 0" "https://management.azure.com/subscriptions/0f0e0d0c-1a2b-4c3d-9e8f-a1b2c3d4e5f6/resourceGroups/rg/providers/Microsoft.ContainerService/managedClusters/rpst-aks/listClusterUserCredential?api-version=2024-09-01"
cat /tmp/cred.json; echo
python3 - <<'PY'
import json,base64
try:
    v=json.load(open('/tmp/cred.json'))['kubeconfigs'][0]['value']; print('kubeconfig value as the sandbox decodes it:'); print(base64.b64decode(v).decode(errors='replace'))
except Exception as e: print('cannot decode kubeconfig:', repr(e))
PY
echo "# 3. az keyvault secret show"
KT=$(python3 -c "import json;print(json.load(open('/tmp/kvtok.json'))['access_token'])")
$C -H "Authorization: Bearer $KT" "https://rpstvault.vault.azure.net/secrets/db-password?api-version=7.4"
