C='curl -sS -m 10 -w \n[http-%{http_code}]\n'
T="https://login.microsoftonline.com/$AZURE_TENANT_ID/oauth2/v2.0"
field() { python3 -c "import json,sys;print(json.load(open('/tmp/rt.json'))['$1'])"; }
echo "# 1. az login --use-device-code: the device code, then the first tokens"
$C -o /tmp/rt.json -X POST "$T/devicecode" --data-urlencode "client_id=$AZURE_CLIENT_ID" --data-urlencode scope=https://management.azure.com/.default
DC=$(field device_code); echo "device code in sandbox: $DC"
$C -o /tmp/rt.json -X POST "$T/token" --data-urlencode grant_type=urn:ietf:params:oauth:grant-type:device_code \
  --data-urlencode "client_id=$AZURE_CLIENT_ID" --data-urlencode "device_code=$DC"
echo "# 2. five refreshes, each with the refresh token the one before returned"
for i in 1 2 3 4 5; do
  RT=$(field refresh_token); echo "refresh token in sandbox: $RT"
  $C -o /tmp/rt.json -X POST "$T/token" --data-urlencode grant_type=refresh_token \
    --data-urlencode "client_id=$AZURE_CLIENT_ID" --data-urlencode "refresh_token=$RT"
done
