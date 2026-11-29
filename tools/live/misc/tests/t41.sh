C='curl -sS -m 10 -w \n[http-%{http_code}]\n'
echo "# 1. az login --service-principal: client-credentials token request"
$C -o /tmp/tok.json -X POST "https://login.microsoftonline.com/$AZURE_TENANT_ID/oauth2/v2.0/token" \
  --data-urlencode grant_type=client_credentials --data-urlencode "client_id=$AZURE_CLIENT_ID" \
  --data-urlencode "client_secret=$AZURE_CLIENT_SECRET" --data-urlencode scope=https://management.azure.com/.default
cat /tmp/tok.json; echo
echo "# 1b. the same for Key Vault: a token of its own, with the vault's audience"
$C -o /tmp/kvtok.json -X POST "https://login.microsoftonline.com/$AZURE_TENANT_ID/oauth2/v2.0/token" \
  --data-urlencode grant_type=client_credentials --data-urlencode "client_id=$AZURE_CLIENT_ID" \
  --data-urlencode "client_secret=$AZURE_CLIENT_SECRET" --data-urlencode scope=https://vault.azure.net/.default
