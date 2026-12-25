package detect

import (
	"testing"

	"redactproxy/internal/testkit"
)

// Behaviour on cloud names that embed an address or an identifier.
//
// The wanted rule, used for every case below:
//   - An address is a secret in any spelling (D-03), so an address written
//     with dashes inside a name must not stay readable. Hiding the address
//     part is enough; hiding the whole name is fine too.
//   - A name under an internal suffix or a declared domain is a secret as
//     a whole (D-04).
//   - Other provider names: endpoints of private resources (database,
//     cache, internal load balancer, VPC endpoint, cluster API, account id)
//     should be hidden; public front doors (CDN, API gateway, bucket hosts)
//     are kept. This split is a judgment the design doesn't make yet: every
//     such case is marked "debatable".

func TestBehaviorCloudAWSInstanceNames(t *testing.T) {
	ipRun(t, []ipCase{
		// Private names end in .internal, so the whole name is one hostname;
		// the address in it is hidden with it. The region goes with it too.
		{name: "private name us-east-1", text: "ssh ip-10-0-1-23.ec2.internal", want: []string{"hostname=ip-10-0-1-23.ec2.internal"}, keep: []string{"ssh <hostname>"}},
		{name: "private name regional", text: "ip-10-0-1-23.eu-west-1.compute.internal", want: []string{"hostname=ip-10-0-1-23.eu-west-1.compute.internal"}},
		{name: "private name upper case", text: "IP-10-0-1-23.EC2.INTERNAL", want: []string{"hostname=IP-10-0-1-23.EC2.INTERNAL"}},
		{name: "private name with port", text: "ip-10-0-1-23.ec2.internal:22", want: []string{"hostname=ip-10-0-1-23.ec2.internal"}, keep: []string{"<hostname>:22"}},
		{name: "private name in a URL", text: "https://ip-10-0-1-23.eu-west-1.compute.internal:10250/metrics",
			want: []string{"hostname=ip-10-0-1-23.eu-west-1.compute.internal"}, keep: []string{"https://<hostname>:10250/metrics"}},
		{name: "kubectl get nodes row", text: "ip-10-0-1-23.eu-west-1.compute.internal   Ready   <none>   5d   v1.29.1",
			want: []string{"hostname=ip-10-0-1-23.eu-west-1.compute.internal"}, keep: []string{"Ready", "v1.29.1"}},
		{name: "octet over 255 is still an internal name", text: "ip-300-0-1-23.ec2.internal", want: []string{"hostname=ip-300-0-1-23.ec2.internal"}},
		{name: "ssh user at private name", text: "ssh ec2-user@ip-10-0-1-23.ec2.internal", hide: []string{"10-0-1-23"}, keep: []string{"ssh ec2-user@<hostname>"}},

		// The short name, without a suffix: only the address part is hidden.
		{name: "short name", text: "ip-10-0-1-23", want: []string{"ip=10-0-1-23"}, keep: []string{"ip-<ip>"}},
		{name: "short name as node", text: "ip-10-0-1-23 Ready <none> 5d v1.29.1", want: []string{"ip=10-0-1-23"}, keep: []string{"ip-<ip> Ready"}},
		{name: "short name after ssh user", text: "ssh ec2-user@ip-10-0-1-23", want: []string{"ip=10-0-1-23"}, keep: []string{"ssh ec2-user@ip-<ip>"}},
		{name: "short name with three-digit octet", text: "ip-10-0-1-234", want: []string{"ip=10-0-1-234"}},
		{name: "short name with a longer tail", text: "ip-10-0-1-23-extra", want: []string{"ip=10-0-1-23"}, keep: []string{"ip-<ip>-extra"}},
		{name: "last part too long", text: "ip-10-0-1-2345", want: ipNone},
		{name: "three parts only", text: "ip-10-0-1", want: ipNone},
		{name: "ip is the end of another word", text: "zip-10-0-1-23", want: ipNone},
		{name: "date-like build name", text: "build-2024-01-02-03", want: ipNone},

		// Public names end in amazonaws.com: nothing matches, the public
		// address stays readable with dashes.
		{name: "public name us-east-1", text: "ec2-54-12-34-56.compute-1.amazonaws.com", hide: []string{"54-12-34-56"}, gap: testkit.Leak,
			note: "catchable: ec2-A-B-C-D before .compute(-1).amazonaws.com"},
		{name: "public name regional", text: "ec2-54-12-34-56.eu-central-1.compute.amazonaws.com", hide: []string{"54-12-34-56"}, gap: testkit.Leak, note: "catchable"},
		{name: "public name with port", text: "ec2-54-12-34-56.compute-1.amazonaws.com:22", hide: []string{"54-12-34-56"}, gap: testkit.Leak, note: "catchable"},
		{name: "public short name", text: "host ec2-54-12-34-56 is up", hide: []string{"54-12-34-56"}, gap: testkit.Leak, note: "catchable: the ec2- prefix, like ip-"},
		{name: "ssh user at public name", text: "ssh -i k.pem ec2-user@ec2-54-12-34-56.compute-1.amazonaws.com", hide: []string{"54-12-34-56"}, keep: []string{"ec2-user@"},
			gap: testkit.Wrong, note: "the address is hidden only by accident: user@name is taken for an email address"},
		{name: "public IPv6 name", text: "ec2-2001-db8-85a3-0-0-8a2e-370-7334.eu-west-1.compute.amazonaws.com", hide: []string{"2001-db8-85a3"}, gap: testkit.Leak,
			note: "catchable: eight dashed hex groups after ec2-"},

		// Resource-name hostnames carry the instance id, not the address.
		{name: "resource name", text: "i-0abc123def4567890.eu-west-1.compute.internal", want: []string{"hostname=i-0abc123def4567890.eu-west-1.compute.internal"}},
		{name: "bare instance id", text: "instance i-0abc123def4567890 is stopped", want: ipNone,
			note: "debatable: resource ids are not in the design's list of secrets"},
	})
}

func TestBehaviorCloudAWSServiceNames(t *testing.T) {
	rds := "c9akciq32rds1.eu-west-1.rds.amazonaws.com"
	ipRun(t, []ipCase{
		// Endpoints of private resources.
		{name: "RDS endpoint", text: "mydb." + rds, hide: []string{"mydb.c9akciq32rds1"}, gap: testkit.Leak,
			note: "debatable: not under an internal suffix (D-04); hidden only when the user declares it"},
		{name: "RDS cluster endpoint with port", text: "mydb.cluster-" + rds + ":5432", hide: []string{"c9akciq32rds1"}, gap: testkit.Leak, note: "debatable"},
		{name: "RDS endpoint under a declared domain", text: "mydb." + rds + ":5432", domains: []string{rds},
			want: []string{"hostname=mydb." + rds}, keep: []string{"<hostname>:5432"}},
		{name: "declared RDS suffix leaves other accounts alone", text: "other.c1x2y3z4abcd.eu-west-1.rds.amazonaws.com", domains: []string{rds}, want: ipNone},
		{name: "ElastiCache node", text: "my-cache.abc123.0001.euw1.cache.amazonaws.com:6379", hide: []string{"my-cache.abc123"}, gap: testkit.Leak, note: "debatable"},
		{name: "internal load balancer", text: "internal-my-lb-1234567890.eu-west-1.elb.amazonaws.com", hide: []string{"internal-my-lb-1234567890"}, gap: testkit.Leak,
			note: "debatable; catchable: the internal- prefix before .elb.amazonaws.com"},
		{name: "VPC endpoint", text: "vpce-0123456789abcdef0-abcd1234.ec2.eu-west-1.vpce.amazonaws.com", hide: []string{"vpce-0123456789abcdef0"}, gap: testkit.Leak, note: "debatable"},
		{name: "EKS API endpoint", text: "https://0123456789ABCDEF0123456789ABCDEF.gr7.eu-west-1.eks.amazonaws.com", hide: []string{"0123456789ABCDEF0123456789ABCDEF"}, gap: testkit.Leak, note: "debatable"},

		// The 12-digit account id.
		{name: "account id in an IAM ARN", text: "arn:aws:iam::123456789012:role/deploy", hide: []string{"123456789012"}, keep: []string{"arn:aws:iam::", ":role/deploy"},
			gap: testkit.Leak, note: "debatable: AWS doesn't call it a secret, security teams usually hide it; catchable by its place in the ARN"},
		{name: "account id in an EC2 ARN", text: "arn:aws:ec2:eu-west-1:123456789012:instance/i-0abc123def4567890", hide: []string{"123456789012"}, gap: testkit.Leak, note: "debatable"},
		{name: "account id in an ECR registry host", text: "123456789012.dkr.ecr.eu-west-1.amazonaws.com/app:latest", hide: []string{"123456789012"}, keep: []string{"/app:latest"},
			gap: testkit.Leak, note: "debatable; catchable: before .dkr.ecr."},
		{name: "account id in an SQS URL", text: "https://sqs.eu-west-1.amazonaws.com/123456789012/my-queue", hide: []string{"123456789012"}, gap: testkit.Leak, note: "debatable; catchable: first path part"},
		{name: "bare 12-digit number", text: "account 123456789012", want: ipNone, note: "accepted: a number without a position that says what it is"},
		{name: "ARN without account id", text: "arn:aws:s3:::my-private-bucket/key", want: ipNone},

		// Public front doors and service endpoints are kept.
		{name: "public load balancer", text: "my-lb-1234567890.eu-west-1.elb.amazonaws.com", want: ipNone, note: "debatable"},
		{name: "S3 virtual-hosted bucket", text: "https://my-private-bucket.s3.eu-west-1.amazonaws.com/key.txt", want: ipNone, note: "debatable: bucket names often carry the company name"},
		{name: "S3 path style", text: "https://s3.eu-west-1.amazonaws.com/my-private-bucket/key.txt", want: ipNone, note: "debatable"},
		{name: "S3 URI", text: "s3://my-private-bucket/path/key.txt", want: ipNone, note: "debatable"},
		{name: "API Gateway", text: "https://abc123def4.execute-api.eu-west-1.amazonaws.com/prod/users", want: ipNone, note: "debatable"},
		{name: "CloudFront", text: "https://d111111abcdef8.cloudfront.net/index.html", want: ipNone},
		{name: "Lambda URL", text: "https://abcdefghij1234567890abcdefghij12.lambda-url.eu-west-1.on.aws/", want: ipNone, note: "debatable"},
		{name: "regional service endpoint", text: "https://sts.eu-west-1.amazonaws.com", want: ipNone},
	})
}

func TestBehaviorCloudGCPAndAzure(t *testing.T) {
	ipRun(t, []ipCase{
		{name: "GCP zonal name", text: "vm-1.europe-west1-b.c.my-project-123.internal", want: []string{"hostname=vm-1.europe-west1-b.c.my-project-123.internal"}},
		{name: "GCP global name", text: "vm-1.c.my-project-123.internal", want: []string{"hostname=vm-1.c.my-project-123.internal"}},
		// The address part is hidden, the provider suffix stays readable.
		{name: "GCP reverse name of an external address", text: "5.0.128.10.bc.googleusercontent.com", want: []string{"ip=5.0.128.10"}, keep: []string{"<ip>.bc.googleusercontent.com"}},
		{name: "GCP name with a forward address", text: "10.128.0.5.bc.googleusercontent.com", want: []string{"ip=10.128.0.5"}, keep: []string{"<ip>.bc.googleusercontent.com"}},
		{name: "App Engine host", text: "my-project.appspot.com", want: ipNone, note: "debatable: public front door"},
		{name: "Cloud Run host", text: "my-func-abc123-ew.a.run.app", want: ipNone, note: "debatable: public front door"},

		// Azure's internal names don't END in .internal.
		{name: "Azure internal name", text: "my-vm.abcdefghijklmnop.fx.internal.cloudapp.net", hide: []string{"my-vm.abcdefghijklmnop"}, gap: testkit.Leak,
			note: "catchable: the suffix internal.cloudapp.net is as internal as .internal"},
		{name: "Azure SQL server", text: "myserver.database.windows.net", hide: []string{"myserver"}, gap: testkit.Leak, note: "debatable: like the RDS endpoint"},
		{name: "Azure blob host", text: "myaccount.blob.core.windows.net", want: ipNone, note: "debatable: public front door"},
		{name: "Azure web app", text: "myapp.azurewebsites.net", want: ipNone},
		{name: "Azure public VM label", text: "myvm.westeurope.cloudapp.azure.com", want: ipNone, note: "debatable"},
	})
}

func TestBehaviorCloudKubernetes(t *testing.T) {
	ipRun(t, []ipCase{
		{name: "service name", text: "my-svc.my-ns.svc.cluster.local", want: []string{"hostname=my-svc.my-ns.svc.cluster.local"}},
		{name: "service name with port and path", text: "my-svc.my-ns.svc.cluster.local:8080/health", want: []string{"hostname=my-svc.my-ns.svc.cluster.local"}, keep: []string{"<hostname>:8080/health"}},
		{name: "stateful set pod", text: "web-0.web.default.svc.cluster.local", want: []string{"hostname=web-0.web.default.svc.cluster.local"}},
		{name: "system service", text: "kube-dns.kube-system.svc.cluster.local", want: []string{"hostname=kube-dns.kube-system.svc.cluster.local"}},
		{name: "pod name with dashed address", text: "10-244-1-5.default.pod.cluster.local", want: []string{"hostname=10-244-1-5.default.pod.cluster.local"}},
		{name: "service name cut at svc", text: "curl my-svc.my-ns.svc:8080", hide: []string{"my-svc.my-ns"}, gap: testkit.Leak,
			note: "catchable: name.namespace.svc is the cluster search-path form"},
		{name: "pod name cut at pod", text: "10-244-1-5.default.pod", hide: []string{"10-244-1-5"}, gap: testkit.Leak, note: "catchable: A-B-C-D.namespace.pod"},
		{name: "dashed pod address alone", text: "pod-ip 10-244-1-5", hide: []string{"10-244-1-5"}, gap: testkit.Leak, note: "accepted: four dashed numbers without a known suffix"},
	})
}

func TestBehaviorCloudReverseDNS(t *testing.T) {
	ipRun(t, []ipCase{
		// The reversed octets are hidden as an address of their own; the
		// suffix stays, so the model still sees it is a reverse name.
		{name: "in-addr.arpa", text: "5.0.128.10.in-addr.arpa", want: []string{"ip=5.0.128.10"}, keep: []string{"<ip>.in-addr.arpa"}},
		{name: "PTR record to a GCP name", text: "5.0.128.10.in-addr.arpa. 300 IN PTR vm-1.c.my-project-123.internal.",
			want: []string{"ip=5.0.128.10", "hostname=vm-1.c.my-project-123.internal"}, keep: []string{"<ip>.in-addr.arpa. 300 IN PTR <hostname>."}},
		{name: "host output for a pod", text: "5.1.244.10.in-addr.arpa domain name pointer 10-244-1-5.default.pod.cluster.local.",
			want: []string{"ip=5.1.244.10", "hostname=10-244-1-5.default.pod.cluster.local"}},
		{name: "reverse zone of a /16", text: "zone 128.10.in-addr.arpa", hide: []string{"128.10.in-addr"}, gap: testkit.Leak,
			note: "catchable: the suffix says the labels are octets, here of the network 10.128/16"},
		{name: "reverse zone of a /24", text: "zone 0.128.10.in-addr.arpa", hide: []string{"0.128.10"}, gap: testkit.Leak, note: "catchable"},
		{name: "ip6.arpa", text: "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa", hide: []string{"8.b.d.0.1.0.0.2"}, gap: testkit.Leak,
			note: "catchable: 32 one-digit labels before ip6.arpa"},
	})
}

func TestBehaviorCloudWildcardDNS(t *testing.T) {
	ipRun(t, []ipCase{
		{name: "nip.io dotted", text: "10.0.0.1.nip.io", want: []string{"ip=10.0.0.1"}, keep: []string{"<ip>.nip.io"}},
		{name: "nip.io dotted with a name", text: "app.10.0.0.1.nip.io", want: []string{"ip=10.0.0.1"}, keep: []string{"app.<ip>.nip.io"}},
		{name: "nip.io dotted with a name that ends in a digit", text: "web1.10.0.0.1.nip.io", hide: []string{"10.0.0.1"}, gap: testkit.Leak,
			note: "catchable: a name goes on behind it; an address known from elsewhere is found (address_test.go)"},
		{name: "sslip.io dotted", text: "10.0.0.1.sslip.io", want: []string{"ip=10.0.0.1"}, keep: []string{"<ip>.sslip.io"}},
		{name: "nip.io dashed", text: "10-0-0-1.nip.io", hide: []string{"10-0-0-1"}, gap: testkit.Leak, note: "catchable: A-B-C-D before .nip.io"},
		{name: "nip.io dashed with a name", text: "app-10-0-0-1.nip.io", hide: []string{"10-0-0-1"}, gap: testkit.Leak, note: "catchable"},
		{name: "sslip.io dashed", text: "10-0-0-1.sslip.io", hide: []string{"10-0-0-1"}, gap: testkit.Leak, note: "catchable"},
		{name: "sslip.io dashed under a name", text: "app.192-168-1-250.sslip.io", hide: []string{"192-168-1-250"}, gap: testkit.Leak, note: "catchable"},
		{name: "nip.io hex", text: "0a000001.nip.io", hide: []string{"0a000001"}, gap: testkit.Leak, note: "catchable only by the suffix: eight hex digits before .nip.io"},
	})
}

func TestBehaviorCloudInContext(t *testing.T) {
	ipRun(t, []ipCase{
		{name: "docker pull from ECR", text: "docker pull 123456789012.dkr.ecr.eu-west-1.amazonaws.com/app:1.4.2", hide: []string{"123456789012"}, keep: []string{"/app:1.4.2"},
			gap: testkit.Leak, note: "debatable; catchable: before .dkr.ecr."},
		{name: "role ARN in JSON", text: `{"RoleArn": "arn:aws:iam::123456789012:role/deploy"}`, hide: []string{"123456789012"}, gap: testkit.Leak, note: "debatable"},
		{name: "kubeconfig server on EKS", text: "server: https://0123456789ABCDEF0123456789ABCDEF.gr7.eu-west-1.eks.amazonaws.com", hide: []string{"0123456789ABCDEF"}, gap: testkit.Leak, note: "debatable"},
		{name: "PGHOST with an RDS endpoint", text: "PGHOST=mydb.c9akciq32rds1.eu-west-1.rds.amazonaws.com", hide: []string{"c9akciq32rds1"}, gap: testkit.Leak, note: "debatable; catchable: the key says host"},
		{name: "redis URL with an ElastiCache node", text: "redis://my-cache.abc123.0001.euw1.cache.amazonaws.com:6379/0", hide: []string{"my-cache.abc123"}, gap: testkit.Leak, note: "debatable"},
		{name: "known_hosts line with a public EC2 name", text: "ec2-54-12-34-56.eu-central-1.compute.amazonaws.com,54.12.34.56 ecdsa-sha2-nistp256", hide: []string{"54-12-34-56", "54.12.34.56"},
			gap: testkit.Leak, note: "the dotted address is hidden, its dashed twin in the same line is not"},
		{name: "private name next to its address", text: "10.0.1.23 ip-10-0-1-23.eu-west-1.compute.internal", want: []string{"ip=10.0.1.23", "hostname=ip-10-0-1-23.eu-west-1.compute.internal"}},
		{name: "EC2 metadata URL", text: "curl http://169.254.169.254/latest/meta-data/local-ipv4", want: ipNone,
			note: "the same address in every cloud; the gateway never connects to it"},
		{name: "GKE node name", text: "gke-cluster-default-pool-1a2b3c4d-abcd Ready", want: ipNone, note: "accepted: a name without a dot, see the dotless suite"},
		{name: "Azure private link zone", text: "myserver.privatelink.database.windows.net", hide: []string{"myserver"}, gap: testkit.Leak, note: "debatable: private by its name"},
		{name: "S3 website host", text: "http://my-site.s3-website-eu-west-1.amazonaws.com", want: ipNone, note: "debatable: public front door"},
	})
	// A known address doesn't help for its dashed twin in a cloud name.
	ipSeq(t, "address seen before its cloud name", nil, []ipCase{
		{name: "first sight", text: "54.12.34.56", want: []string{"ip=54.12.34.56"}},
		{name: "public EC2 name later", text: "ec2-54-12-34-56.compute-1.amazonaws.com", hide: []string{"54-12-34-56"}, gap: testkit.Leak,
			note: "catchable: the dashed spelling of a known address"},
		{name: "wildcard DNS name later", text: "54.12.34.56.nip.io", want: []string{"ip=54.12.34.56"}},
	})
}
