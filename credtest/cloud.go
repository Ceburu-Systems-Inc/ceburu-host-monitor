package credtest

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

func cloudProbes(cfg Config) map[Kind]Probe {
	return map[Kind]Probe{
		AWS:        ProbeFunc(func(ctx context.Context, r Request, c Credential) Outcome { return checkAWS(ctx, r, c, cfg) }),
		Azure:      ProbeFunc(func(ctx context.Context, r Request, c Credential) Outcome { return checkAzure(ctx, r, c, cfg) }),
		GCP:        ProbeFunc(func(ctx context.Context, r Request, c Credential) Outcome { return checkGCP(ctx, r, c, cfg) }),
		Kubernetes: ProbeFunc(func(ctx context.Context, r Request, c Credential) Outcome { return checkKubernetes(ctx, r, c, cfg) }),
	}
}

func cloudURL(r Request, endpoint string) (string, error) {
	return endpointURL(Request{Target: endpoint, Options: Options{AllowInsecure: r.Options.AllowInsecure}}, "")
}
func cloudReadOutcome(name, message string) Outcome {
	out := authorized()
	out.Message = message
	out.Checks = []Check{{Name: name, Stage: Authorization, State: Passed, Code: "read_access", Message: message}}
	return out
}
func cloudReadFailure(err error) Outcome {
	out := apiFailure(err)
	out.Authentication = Passed
	out.Authorization = Unknown
	return out
}
func cloudIdentifier(value string) bool {
	if value == "" || len(value) > 256 {
		return false
	}
	for _, character := range value {
		if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || strings.ContainsRune("-_.", character) {
			continue
		}
		return false
	}
	return true
}

func awsSignedRequest(ctx context.Context, client *apiClient, c Credential, endpoint, service, region string, form url.Values) (int, []byte, error) {
	body := []byte(form.Encode())
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(string(body)))
	if err != nil {
		return 0, nil, errAPIConfiguration
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	sum := sha256.Sum256(body)
	err = v4.NewSigner().SignHTTP(ctx, aws.Credentials{AccessKeyID: c.Get("access_key_id"), SecretAccessKey: c.Get("secret_access_key"), SessionToken: c.Get("session_token")}, request, hex.EncodeToString(sum[:]), service, region, time.Now())
	if err != nil {
		return 0, nil, errAPIConfiguration
	}
	return client.request(ctx, http.MethodPost, endpoint, request.Header, body)
}

func checkAWS(ctx context.Context, r Request, c Credential, cfg Config) Outcome {
	if c.Get("access_key_id") == "" || c.Get("secret_access_key") == "" || (r.Options.AuthMethod != "" && r.Options.AuthMethod != "access_key") {
		return failure(Configuration, "invalid_configuration")
	}
	if r.Options.Capability != "" && r.Options.Capability != "read" && r.Options.Capability != "metrics" {
		return failure(Configuration, "invalid_configuration")
	}
	region := r.Options.Region
	if region == "" {
		region = "us-east-1"
	}
	if !cloudIdentifier(region) {
		return failure(Configuration, "invalid_configuration")
	}
	endpoint, err := endpointURL(r, "")
	if err != nil {
		return failure(Configuration, "invalid_configuration")
	}
	client, err := newAPIClient(r, c, cfg)
	if err != nil {
		return failure(Configuration, "invalid_configuration")
	}
	defer client.close()
	identityForm := url.Values{"Action": []string{"GetCallerIdentity"}, "Version": []string{"2011-06-15"}}
	controlStatus, controlData, controlErr := client.request(ctx, http.MethodPost, endpoint, http.Header{"Content-Type": []string{"application/x-www-form-urlencoded"}}, []byte(identityForm.Encode()))
	if controlErr != nil {
		return apiFailure(controlErr)
	}
	if controlStatus >= 200 && controlStatus < 300 {
		return failure(Authentication, "public_endpoint")
	}
	controlCode := awsErrorCode(controlData)
	if controlStatus != 401 && controlStatus != 403 && controlCode != "MissingAuthenticationToken" && controlCode != "MissingAuthenticationTokenException" {
		return httpFailure(controlStatus, false)
	}
	status, data, err := awsSignedRequest(ctx, client, c, endpoint, "sts", region, identityForm)
	if err != nil {
		return apiFailure(err)
	}
	if status < 200 || status >= 300 {
		return awsFailure(status, data, false)
	}
	var identity struct {
		XMLName xml.Name
		Result  struct {
			Arn     string `xml:"Arn"`
			Account string `xml:"Account"`
			UserID  string `xml:"UserId"`
		} `xml:"GetCallerIdentityResult"`
	}
	if xml.Unmarshal(data, &identity) != nil || identity.XMLName.Local != "GetCallerIdentityResponse" || !strings.HasPrefix(identity.Result.Arn, "arn:") || len(identity.Result.Account) != 12 || identity.Result.UserID == "" {
		return failure(Authentication, "protocol_error")
	}
	for _, digit := range identity.Result.Account {
		if digit < '0' || digit > '9' {
			return failure(Authentication, "protocol_error")
		}
	}
	if r.Options.Capability == "" {
		out := authenticated()
		out.Message = "AWS STS accepted the explicit access keys; CloudWatch permissions were not checked."
		return out
	}
	endpoint = r.Options.ResourceURL
	if endpoint == "" {
		suffix := "amazonaws.com"
		if strings.HasPrefix(region, "cn-") {
			suffix = "amazonaws.com.cn"
		}
		endpoint = "https://monitoring." + region + "." + suffix
	}
	endpoint, err = cloudURL(r, endpoint)
	if err != nil {
		return failure(Configuration, "invalid_configuration")
	}
	status, data, err = awsSignedRequest(ctx, client, c, endpoint, "monitoring", region, url.Values{"Action": []string{"ListMetrics"}, "Version": []string{"2010-08-01"}, "Namespace": []string{"AWS/EC2"}, "MetricName": []string{"CPUUtilization"}})
	if err != nil {
		return cloudReadFailure(err)
	}
	if status < 200 || status >= 300 {
		return awsFailure(status, data, true)
	}
	var metrics struct {
		XMLName xml.Name
		Result  *struct{} `xml:"ListMetricsResult"`
	}
	if xml.Unmarshal(data, &metrics) != nil || metrics.XMLName.Local != "ListMetricsResponse" || metrics.Result == nil {
		out := failure(Authorization, "protocol_error")
		out.Authentication = Passed
		return out
	}
	return cloudReadOutcome("cloudwatch_list_metrics", "AWS credentials accepted and CloudWatch ListMetrics succeeded for EC2 CPUUtilization; metric datapoint and other service permissions were not checked.")
}

func awsFailure(status int, data []byte, known bool) Outcome {
	code := awsErrorCode(data)
	switch code {
	case "InvalidClientTokenId", "ExpiredToken", "ExpiredTokenException", "SignatureDoesNotMatch", "InvalidSignatureException", "UnrecognizedClientException":
		return failure(Authentication, "authentication_failed")
	case "RequestTimeTooSkewed", "RequestExpired":
		return failure(Configuration, "invalid_configuration")
	case "AccessDenied", "AccessDeniedException", "UnauthorizedOperation":
		if known {
			return failure(Authorization, "permission_denied")
		}
		return failure(Authentication, "forbidden")
	}
	return httpFailure(status, known)
}

func awsErrorCode(data []byte) string {
	var reply struct {
		Error struct {
			Code string `xml:"Code"`
		} `xml:"Error"`
	}
	_ = xml.Unmarshal(data, &reply)
	return reply.Error.Code
}

func checkAzure(ctx context.Context, r Request, c Credential, cfg Config) Outcome {
	if c.Get("client_id") == "" || c.Get("client_secret") == "" || !cloudIdentifier(r.Options.TenantID) {
		return failure(Configuration, "invalid_configuration")
	}
	if r.Options.Capability != "" && r.Options.Capability != "read" && r.Options.Capability != "resources" {
		return failure(Configuration, "invalid_configuration")
	}
	if r.Options.Capability != "" && r.Options.ResourceURL == "" && !cloudIdentifier(r.Options.SubscriptionID) {
		return failure(Configuration, "scope_required")
	}
	tokenURL := r.Options.TokenURL
	if tokenURL == "" {
		tokenURL = "https://login.microsoftonline.com/" + url.PathEscape(r.Options.TenantID) + "/oauth2/v2.0/token"
	}
	tokenURL, err := cloudURL(r, tokenURL)
	if err != nil {
		return failure(Configuration, "invalid_configuration")
	}
	scope := r.Options.Scope
	if scope == "" {
		scope = "https://management.azure.com/.default"
	}
	client, err := newAPIClient(r, c, cfg)
	if err != nil {
		return failure(Configuration, "invalid_configuration")
	}
	defer client.close()
	token, out := exchangeToken(ctx, client, tokenURL, url.Values{"grant_type": []string{"client_credentials"}, "client_id": []string{c.Get("client_id")}, "client_secret": []string{c.Get("client_secret")}, "scope": []string{scope}}, "", "")
	if token == "" {
		return out
	}
	if r.Options.Capability == "" {
		out.Message = "Microsoft Entra accepted the client credentials; Azure resource permissions were not checked."
		return out
	}
	endpoint := r.Options.ResourceURL
	if endpoint == "" {
		if !cloudIdentifier(r.Options.SubscriptionID) {
			return failure(Configuration, "scope_required")
		}
		endpoint = "https://management.azure.com/subscriptions/" + url.PathEscape(r.Options.SubscriptionID) + "/resources"
	}
	endpoint, err = cloudURL(r, endpoint)
	if err != nil {
		return failure(Configuration, "invalid_configuration")
	}
	endpoint += "?api-version=2021-04-01&%24top=1"
	status, data, err := client.request(ctx, http.MethodGet, endpoint, http.Header{"Authorization": []string{"Bearer " + token}, "Accept": []string{"application/json"}}, nil)
	if err != nil {
		return cloudReadFailure(err)
	}
	if status < 200 || status >= 300 {
		return httpFailure(status, true)
	}
	var resources struct {
		Value *[]json.RawMessage `json:"value"`
	}
	if json.Unmarshal(data, &resources) != nil || resources.Value == nil {
		out := failure(Authorization, "protocol_error")
		out.Authentication = Passed
		return out
	}
	return cloudReadOutcome("azure_resources_list", "Microsoft Entra authenticated the client and Azure resource listing succeeded for the selected scope; other monitoring permissions were not checked.")
}

func serviceAccountAssertion(source, endpoint, scope string) (string, string, error) {
	if len(source) > 512<<10 {
		return "", "", errAPIConfiguration
	}
	var account struct {
		Type    string `json:"type"`
		Email   string `json:"client_email"`
		Key     string `json:"private_key"`
		KeyID   string `json:"private_key_id"`
		Project string `json:"project_id"`
	}
	if json.Unmarshal([]byte(source), &account) != nil || account.Type != "service_account" || len(account.Email) > 320 || !strings.Contains(account.Email, "@") || strings.ContainsAny(account.Email, "\x00\r\n") || len(account.KeyID) > 256 || strings.ContainsAny(account.KeyID, "\x00\r\n") {
		return "", "", errAPIConfiguration
	}
	block, rest := pem.Decode([]byte(account.Key))
	if block == nil || strings.TrimSpace(string(rest)) != "" {
		return "", "", errAPIConfiguration
	}
	var key *rsa.PrivateKey
	if parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		key, _ = parsed.(*rsa.PrivateKey)
	} else if parsed, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		key = parsed
	}
	if key == nil || key.N.BitLen() < 2048 || key.N.BitLen() > 8192 {
		return "", "", errAPIConfiguration
	}
	if err := key.Validate(); err != nil {
		return "", "", errAPIConfiguration
	}
	header := map[string]string{"alg": "RS256", "typ": "JWT"}
	if account.KeyID != "" {
		header["kid"] = account.KeyID
	}
	now := time.Now().Unix()
	claims := map[string]any{"iss": account.Email, "scope": scope, "aud": endpoint, "iat": now, "exp": now + 3600}
	encodedHeader, _ := json.Marshal(header)
	encodedClaims, _ := json.Marshal(claims)
	signingInput := base64.RawURLEncoding.EncodeToString(encodedHeader) + "." + base64.RawURLEncoding.EncodeToString(encodedClaims)
	digest := sha256.Sum256([]byte(signingInput))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", "", errors.New("service account signing failed")
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature), account.Project, nil
}

func checkGCP(ctx context.Context, r Request, c Credential, cfg Config) Outcome {
	source, token := c.Get("service_account_json"), c.Get("token")
	if source == "" && token == "" || source != "" && token != "" {
		return failure(Configuration, "invalid_configuration")
	}
	if r.Options.Capability != "" && r.Options.Capability != "read" && r.Options.Capability != "metrics" {
		return failure(Configuration, "invalid_configuration")
	}
	if source != "" && r.Options.AuthMethod != "" && r.Options.AuthMethod != "service_account" || token != "" && r.Options.AuthMethod != "" && r.Options.AuthMethod != "bearer" {
		return failure(Configuration, "invalid_configuration")
	}
	client, err := newAPIClient(r, c, cfg)
	if err != nil {
		return failure(Configuration, "invalid_configuration")
	}
	defer client.close()
	known := false
	project := r.Options.ProjectID
	if source != "" {
		endpoint := r.Options.TokenURL
		if endpoint == "" {
			endpoint = "https://oauth2.googleapis.com/token"
		}
		endpoint, err = cloudURL(r, endpoint)
		if err != nil {
			return failure(Configuration, "invalid_configuration")
		}
		scope := r.Options.Scope
		if scope == "" {
			scope = "https://www.googleapis.com/auth/monitoring.read"
		}
		assertion, keyProject, err := serviceAccountAssertion(source, endpoint, scope)
		if err != nil {
			return failure(Configuration, "invalid_configuration")
		}
		if project == "" {
			project = keyProject
		}
		var out Outcome
		token, out = exchangeToken(ctx, client, endpoint, url.Values{"grant_type": []string{"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": []string{assertion}}, "", "")
		if token == "" {
			return out
		}
		known = true
		if r.Options.Capability == "" {
			out.Message = "Google accepted the signed service-account assertion; monitoring read permissions were not checked."
			return out
		}
	}
	endpoint := r.Options.ResourceURL
	if endpoint == "" {
		if !cloudIdentifier(project) {
			return failure(Configuration, "scope_required")
		}
		endpoint = "https://monitoring.googleapis.com/v3/projects/" + url.PathEscape(project) + "/monitoredResourceDescriptors"
	}
	endpoint, err = cloudURL(r, endpoint)
	if err != nil {
		return failure(Configuration, "invalid_configuration")
	}
	endpoint += "?pageSize=1"
	if !known {
		status, _, err := client.request(ctx, http.MethodGet, endpoint, nil, nil)
		if err != nil {
			return apiFailure(err)
		}
		if status >= 200 && status < 300 {
			return failure(Authentication, "public_endpoint")
		}
		if status != 401 && status != 403 {
			return httpFailure(status, false)
		}
	}
	status, data, err := client.request(ctx, http.MethodGet, endpoint, http.Header{"Authorization": []string{"Bearer " + token}, "Accept": []string{"application/json"}}, nil)
	if err != nil {
		if known {
			return cloudReadFailure(err)
		}
		return apiFailure(err)
	}
	if status < 200 || status >= 300 {
		return httpFailure(status, known)
	}
	var descriptors map[string]json.RawMessage
	if json.Unmarshal(data, &descriptors) != nil || descriptors == nil || descriptors["error"] != nil {
		out := failure(Authorization, "protocol_error")
		if known {
			out.Authentication = Passed
		}
		return out
	}
	if raw := descriptors["resourceDescriptors"]; raw != nil {
		var list []json.RawMessage
		if json.Unmarshal(raw, &list) != nil {
			out := failure(Authorization, "protocol_error")
			if known {
				out.Authentication = Passed
			}
			return out
		}
	}
	return cloudReadOutcome("gcp_resource_descriptors_list", "Google authentication and monitored-resource descriptor listing succeeded for the selected project; time-series and other monitoring permissions were not checked.")
}

type kubernetesIdentity struct {
	Kind   string `json:"kind"`
	Status struct {
		UserInfo struct {
			Username string   `json:"username"`
			Groups   []string `json:"groups"`
		} `json:"userInfo"`
	} `json:"status"`
}

func (k kubernetesIdentity) anonymous() bool {
	if k.Status.UserInfo.Username == "system:anonymous" {
		return true
	}
	for _, group := range k.Status.UserInfo.Groups {
		if group == "system:unauthenticated" {
			return true
		}
	}
	return false
}

func checkKubernetes(ctx context.Context, r Request, c Credential, cfg Config) Outcome {
	token := c.Get("token")
	cert, key := c.Get("tls_cert_file"), c.Get("tls_key_file")
	if token == "" && (cert == "" || key == "") || token != "" && (cert != "" || key != "") {
		return failure(Configuration, "invalid_configuration")
	}
	if token != "" && r.Options.AuthMethod != "" && r.Options.AuthMethod != "bearer" || token == "" && r.Options.AuthMethod != "" && r.Options.AuthMethod != "mtls" {
		return failure(Configuration, "invalid_configuration")
	}
	capability := r.Options.Capability
	if capability != "" && capability != "read" && capability != "nodes" && capability != "pods" && capability != "metrics" {
		return failure(Configuration, "invalid_configuration")
	}
	endpoint, err := endpointURL(r, "/apis/authentication.k8s.io/v1/selfsubjectreviews")
	if err != nil {
		return failure(Configuration, "invalid_configuration")
	}
	client, err := newAPIClient(r, c, cfg)
	if err != nil {
		return failure(Configuration, "invalid_configuration")
	}
	defer client.close()
	controlFields := map[string]string{}
	for name, value := range c.fields {
		if name != "tls_cert_file" && name != "tls_key_file" && name != "token" {
			controlFields[name] = value
		}
	}
	control, err := newAPIClient(r, NewCredential(controlFields), cfg)
	if err != nil {
		return failure(Configuration, "invalid_configuration")
	}
	defer control.close()
	body := []byte(`{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview"}`)
	headers := http.Header{"Content-Type": []string{"application/json"}, "Accept": []string{"application/json"}}
	status, data, controlErr := control.request(ctx, http.MethodPost, endpoint, headers, body)
	challenged := status == 401 || status == 403
	if controlErr != nil {
		if token != "" || !clientCertificateRequired(controlErr) {
			return apiFailure(controlErr)
		}
		challenged = true
	}
	if !challenged {
		if status < 200 || status >= 300 {
			return httpFailure(status, false)
		}
		var identity kubernetesIdentity
		if json.Unmarshal(data, &identity) != nil || identity.Kind != "SelfSubjectReview" || identity.Status.UserInfo.Username == "" {
			return failure(Authentication, "protocol_error")
		}
		if !identity.anonymous() {
			return failure(Authentication, "public_endpoint")
		}
	}
	if token != "" {
		headers.Set("Authorization", "Bearer "+token)
	}
	status, data, err = client.request(ctx, http.MethodPost, endpoint, headers, body)
	if err != nil {
		return apiFailure(err)
	}
	if status < 200 || status >= 300 {
		return httpFailure(status, false)
	}
	var identity kubernetesIdentity
	if json.Unmarshal(data, &identity) != nil || identity.Kind != "SelfSubjectReview" || identity.Status.UserInfo.Username == "" {
		return failure(Authentication, "protocol_error")
	}
	if identity.anonymous() {
		return failure(Authentication, "public_endpoint")
	}
	if capability == "" {
		out := authenticated()
		out.Message = "Kubernetes SelfSubjectReview confirmed a non-anonymous identity; monitoring resource permissions were not checked."
		return out
	}
	resource, group := "nodes", ""
	if capability == "pods" {
		resource = "pods"
	}
	if capability == "metrics" {
		group = "metrics.k8s.io"
	}
	review := map[string]any{"apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview", "spec": map[string]any{"resourceAttributes": map[string]string{"group": group, "resource": resource, "verb": "list"}}}
	body, _ = json.Marshal(review)
	endpoint, err = endpointURL(r, "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews")
	if err != nil {
		return failure(Configuration, "invalid_configuration")
	}
	status, data, err = client.request(ctx, http.MethodPost, endpoint, headers, body)
	if err != nil {
		return cloudReadFailure(err)
	}
	if status < 200 || status >= 300 {
		return httpFailure(status, true)
	}
	var permission struct {
		Kind   string `json:"kind"`
		Status struct {
			Allowed         *bool  `json:"allowed"`
			Denied          bool   `json:"denied"`
			EvaluationError string `json:"evaluationError"`
		} `json:"status"`
	}
	if json.Unmarshal(data, &permission) != nil || permission.Kind != "SelfSubjectAccessReview" || permission.Status.Allowed == nil || *permission.Status.Allowed && permission.Status.Denied || permission.Status.EvaluationError != "" {
		out := failure(Authorization, "protocol_error")
		out.Authentication = Passed
		return out
	}
	if !*permission.Status.Allowed {
		return failure(Authorization, "permission_denied")
	}
	message := "Kubernetes authenticated the identity and authorized cluster-wide list on core nodes; other permissions were not checked."
	if capability == "pods" {
		message = "Kubernetes authenticated the identity and authorized cluster-wide list on core pods; other permissions were not checked."
	}
	if capability == "metrics" {
		message = "Kubernetes authenticated the identity and authorized cluster-wide list on metrics.k8s.io nodes; other permissions were not checked."
	}
	return cloudReadOutcome("kubernetes_list_"+resource, message)
}
