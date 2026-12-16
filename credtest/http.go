package credtest

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var errResponseLimit = errors.New("API response limit")
var errAPIConfiguration = errors.New("invalid API configuration")
var errAPIProtocol = errors.New("unexpected API protocol")

type apiClient struct {
	client        *http.Client
	maxBytes      int64
	allowInsecure bool
}

func validAPIHeader(name string) bool {
	if name == "" {
		return false
	}
	for _, character := range name {
		if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", character) {
			continue
		}
		return false
	}
	return true
}

func newAPIClient(r Request, c Credential, cfg Config) (*apiClient, error) {
	secure, err := tlsConfig(r, c)
	if err != nil {
		return nil, errAPIConfiguration
	}
	if secure == nil {
		secure = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	// The OAuth issuer and protected resource can use different hostnames.
	if r.Options.ServerName == "" {
		secure.ServerName = ""
	}
	maxBytes := cfg.MaxResponseBytes
	if maxBytes < 1024 || maxBytes > 16<<20 {
		return nil, errAPIConfiguration
	}
	transport := &http.Transport{TLSClientConfig: secure, Proxy: nil, DialContext: (&net.Dialer{}).DialContext,
		TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 15 * time.Second, MaxResponseHeaderBytes: maxBytes,
		MaxConnsPerHost: 1, DisableKeepAlives: true, ForceAttemptHTTP2: false}
	return &apiClient{client: &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, maxBytes: maxBytes, allowInsecure: r.Options.AllowInsecure}, nil
}

func (c *apiClient) close() { c.client.CloseIdleConnections() }

func endpointURL(r Request, path string) (string, error) {
	target := r.Target
	if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	u, err := url.Parse(target)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(target, "\x00\r\n\\") ||
		(u.Scheme != "https" && (u.Scheme != "http" || !r.Options.AllowInsecure)) {
		return "", errAPIConfiguration
	}
	if port := u.Port(); port != "" {
		number, e := strconv.Atoi(port)
		if e != nil || number < 1 || number > 65535 {
			return "", errAPIConfiguration
		}
	}
	if r.Port < 0 || r.Port > 65535 {
		return "", errAPIConfiguration
	}
	if r.Port > 0 {
		u.Host = net.JoinHostPort(u.Hostname(), strconv.Itoa(r.Port))
	}
	if strings.ContainsAny(path, "\x00\r\n\\") {
		return "", errAPIConfiguration
	}
	relative, err := url.Parse(path)
	if err != nil || relative.IsAbs() || relative.Host != "" || relative.User != nil || relative.RawQuery != "" || relative.ForceQuery || relative.Fragment != "" {
		return "", errAPIConfiguration
	}
	if path != "" {
		joined, err := url.JoinPath(u.String(), path)
		if err != nil {
			return "", errAPIConfiguration
		}
		u, err = url.Parse(joined)
		if err != nil {
			return "", errAPIConfiguration
		}
	}
	return u.String(), nil
}

func (c *apiClient) request(ctx context.Context, method, endpoint string, headers http.Header, body []byte) (int, []byte, error) {
	// Only built-in callers construct query parameters. Public Request targets,
	// paths and token URLs are validated separately without query strings.
	u, err := url.Parse(endpoint)
	if err != nil || strings.ContainsAny(u.RawQuery, "\x00\r\n") {
		return 0, nil, errAPIConfiguration
	}
	query := u.RawQuery
	u.RawQuery = ""
	u.ForceQuery = false
	validated, err := endpointURL(Request{Target: u.String(), Options: Options{AllowInsecure: c.allowInsecure}}, "")
	if err != nil {
		return 0, nil, err
	}
	if query != "" {
		validated += "?" + query
	}
	if method != http.MethodGet && method != http.MethodPost || len(body) > 1<<20 {
		return 0, nil, errAPIConfiguration
	}
	request, err := http.NewRequestWithContext(ctx, method, validated, bytes.NewReader(body))
	if err != nil {
		return 0, nil, errAPIConfiguration
	}
	for name, values := range headers {
		if !validAPIHeader(name) || strings.EqualFold(name, "Cookie") || strings.EqualFold(name, "Proxy-Authorization") {
			return 0, nil, errAPIConfiguration
		}
		for _, value := range values {
			if strings.ContainsAny(value, "\x00\r\n") {
				return 0, nil, errAPIConfiguration
			}
			request.Header.Add(name, value)
		}
	}
	response, err := c.client.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	remaining := c.maxBytes - int64(len(response.Status)+2)
	for name, values := range response.Header {
		for _, value := range values {
			remaining -= int64(len(name) + len(value) + 4)
		}
	}
	if remaining < 0 {
		return response.StatusCode, nil, errResponseLimit
	}
	reader := io.Reader(response.Body)
	encoding := strings.ToLower(strings.TrimSpace(response.Header.Get("Content-Encoding")))
	if encoding == "gzip" && !response.Uncompressed {
		decoded, e := gzip.NewReader(response.Body)
		if e != nil {
			return response.StatusCode, nil, errAPIProtocol
		}
		defer decoded.Close()
		reader = decoded
	} else if encoding != "" && encoding != "identity" && !response.Uncompressed {
		return response.StatusCode, nil, errAPIProtocol
	}
	data, err := io.ReadAll(io.LimitReader(reader, remaining+1))
	if err != nil {
		return response.StatusCode, nil, err
	}
	if int64(len(data)) > remaining {
		return response.StatusCode, nil, errResponseLimit
	}
	return response.StatusCode, data, nil
}

func apiFailure(err error) Outcome {
	if errors.Is(err, errResponseLimit) {
		return failure(Connectivity, "response_limit")
	}
	if errors.Is(err, errAPIConfiguration) {
		return failure(Configuration, "invalid_configuration")
	}
	if errors.Is(err, errAPIProtocol) {
		return failure(Authentication, "protocol_error")
	}
	// Transport header-limit errors are fixed Go errors, not server error bodies.
	if err != nil && strings.Contains(err.Error(), "response headers exceeded") {
		return failure(Connectivity, "response_limit")
	}
	return networkFailure(err)
}

func httpFailure(status int, knownAuthenticated bool) Outcome {
	if status == 401 {
		if knownAuthenticated {
			return failure(Authorization, "permission_denied")
		}
		return failure(Authentication, "authentication_failed")
	}
	if status == 403 {
		if knownAuthenticated {
			return failure(Authorization, "permission_denied")
		}
		return failure(Authentication, "forbidden")
	}
	if status == 429 || status >= 500 {
		return failure(Connectivity, "service_unavailable")
	}
	out := failure(Authentication, "protocol_error")
	if knownAuthenticated {
		out.Authentication = Passed
		out.Stage = Authorization
	}
	return out
}

func exchangeToken(ctx context.Context, client *apiClient, endpoint string, form url.Values, basicUser, basicPassword string) (string, Outcome) {
	headers := http.Header{"Content-Type": []string{"application/x-www-form-urlencoded"}, "Accept": []string{"application/json"}}
	if basicUser != "" || basicPassword != "" {
		request, _ := http.NewRequest(http.MethodPost, "https://example.test", nil)
		request.SetBasicAuth(basicUser, basicPassword)
		headers.Set("Authorization", request.Header.Get("Authorization"))
	}
	status, data, err := client.request(ctx, http.MethodPost, endpoint, headers, []byte(form.Encode()))
	if err != nil {
		return "", apiFailure(err)
	}
	var reply struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		Error       string `json:"error"`
	}
	decoded := json.Unmarshal(data, &reply) == nil
	if status < 200 || status >= 300 {
		if reply.Error == "invalid_client" || reply.Error == "invalid_grant" {
			return "", failure(Authentication, "authentication_failed")
		}
		return "", httpFailure(status, false)
	}
	if !decoded {
		return "", failure(Authentication, "protocol_error")
	}
	if reply.AccessToken == "" || len(reply.AccessToken) > 64<<10 || strings.ContainsAny(reply.AccessToken, "\x00\r\n") || !strings.EqualFold(reply.TokenType, "bearer") {
		return "", failure(Authentication, "protocol_error")
	}
	return reply.AccessToken, authenticated()
}

func httpProbes(config Config) map[Kind]Probe {
	probes := map[Kind]Probe{HTTP: ProbeFunc(func(ctx context.Context, r Request, c Credential) Outcome { return checkHTTP(ctx, r, c, config) }), OAuth2: ProbeFunc(func(ctx context.Context, r Request, c Credential) Outcome { return checkOAuth(ctx, r, c, config) })}
	for kind, probe := range vendorProbes(config) {
		probes[kind] = probe
	}
	return probes
}

func requestAuth(r Request, c Credential) (http.Header, error) {
	headers := http.Header{"Accept": []string{"application/json"}}
	switch r.Options.AuthMethod {
	case "basic":
		if c.Get("username") == "" || c.Get("password") == "" {
			return nil, errAPIConfiguration
		}
		request, _ := http.NewRequest(http.MethodGet, "https://example.test", nil)
		request.SetBasicAuth(c.Get("username"), c.Get("password"))
		headers.Set("Authorization", request.Header.Get("Authorization"))
	case "bearer":
		if c.Get("token") == "" {
			return nil, errAPIConfiguration
		}
		headers.Set("Authorization", "Bearer "+c.Get("token"))
	case "api_key":
		if c.Get("api_key") == "" || !validAPIHeader(r.Options.Header) || strings.EqualFold(r.Options.Header, "Cookie") || strings.EqualFold(r.Options.Header, "Host") || strings.EqualFold(r.Options.Header, "Proxy-Authorization") {
			return nil, errAPIConfiguration
		}
		headers.Set(r.Options.Header, r.Options.HeaderPrefix+c.Get("api_key"))
	case "mtls":
		if c.Get("tls_cert_file") == "" || c.Get("tls_key_file") == "" {
			return nil, errAPIConfiguration
		}
	default:
		return nil, errAPIConfiguration
	}
	return headers, nil
}

func checkHTTP(ctx context.Context, r Request, c Credential, cfg Config) Outcome {
	headers, err := requestAuth(r, c)
	if err != nil {
		return failure(Configuration, "invalid_configuration")
	}
	endpoint, err := endpointURL(r, r.Options.Path)
	if err != nil {
		return failure(Configuration, "invalid_configuration")
	}
	client, err := newAPIClient(r, c, cfg)
	if err != nil {
		return failure(Configuration, "invalid_configuration")
	}
	defer client.close()
	control := client
	if r.Options.AuthMethod == "mtls" {
		plain := c
		fields := map[string]string{}
		for name, value := range c.fields {
			if name != "tls_cert_file" && name != "tls_key_file" {
				fields[name] = value
			}
		}
		plain = NewCredential(fields)
		control, err = newAPIClient(r, plain, cfg)
		if err != nil {
			return failure(Configuration, "invalid_configuration")
		}
		defer control.close()
	}
	status, _, controlErr := control.request(ctx, http.MethodGet, endpoint, nil, nil)
	challenged := status == 401 || status == 403
	if controlErr != nil {
		if r.Options.AuthMethod != "mtls" || !clientCertificateRequired(controlErr) {
			return apiFailure(controlErr)
		}
		challenged = true
	}
	if !challenged {
		if status >= 200 && status < 300 {
			return failure(Authentication, "public_endpoint")
		}
		return httpFailure(status, false)
	}
	status, _, err = client.request(ctx, http.MethodGet, endpoint, headers, nil)
	if err != nil {
		return apiFailure(err)
	}
	if status < 200 || status >= 300 {
		return httpFailure(status, false)
	}
	out := authorized()
	out.Message = "Credentials accepted for the configured protected GET; other API permissions were not checked."
	return out
}

func clientCertificateRequired(err error) bool {
	// TLS alerts identify a missing client certificate. Generic handshake failures
	// and certificate trust errors are insufficient evidence of mTLS protection.
	var alert tls.AlertError
	if errors.As(err, &alert) && uint8(alert) == 116 {
		return true
	}
	return strings.Contains(err.Error(), "remote error: tls: certificate required")
}

func checkOAuth(ctx context.Context, r Request, c Credential, cfg Config) Outcome {
	if c.Get("client_id") == "" || c.Get("client_secret") == "" {
		return failure(Configuration, "invalid_configuration")
	}
	tokenURL := r.Options.TokenURL
	if tokenURL == "" {
		var err error
		tokenURL, err = endpointURL(r, r.Options.Path)
		if err != nil {
			return failure(Configuration, "invalid_configuration")
		}
	}
	if _, err := endpointURL(Request{Target: tokenURL, Options: Options{AllowInsecure: r.Options.AllowInsecure}}, ""); err != nil {
		return failure(Configuration, "invalid_configuration")
	}
	client, err := newAPIClient(r, c, cfg)
	if err != nil {
		return failure(Configuration, "invalid_configuration")
	}
	defer client.close()
	form := url.Values{"grant_type": []string{"client_credentials"}}
	if r.Options.Scope != "" {
		form.Set("scope", r.Options.Scope)
	}
	user, password := c.Get("client_id"), c.Get("client_secret")
	switch r.Options.AuthMethod {
	case "", "basic", "client_secret_basic":
	case "client_secret_post":
		form.Set("client_id", user)
		form.Set("client_secret", password)
		user = ""
		password = ""
	default:
		return failure(Configuration, "invalid_configuration")
	}
	token, out := exchangeToken(ctx, client, tokenURL, form, user, password)
	if token == "" {
		return out
	}
	if r.Options.TokenURL == "" {
		return out
	}
	endpoint, err := endpointURL(r, r.Options.Path)
	if err != nil {
		return failure(Configuration, "invalid_configuration")
	}
	status, _, err := client.request(ctx, http.MethodGet, endpoint, http.Header{"Authorization": []string{"Bearer " + token}, "Accept": []string{"application/json"}}, nil)
	if err != nil {
		out = apiFailure(err)
		out.Authentication = Passed
		return out
	}
	if status < 200 || status >= 300 {
		return httpFailure(status, true)
	}
	out = authorized()
	out.Message = "OAuth client authenticated and the configured protected GET succeeded; other API permissions were not checked."
	return out
}

// These are fixed, read-only API operations. The target is the service origin;
// Options.Path may select another protected read endpoint for the same provider.
func vendorProbes(cfg Config) map[Kind]Probe {
	probes := map[Kind]Probe{}
	for _, kind := range []Kind{"netbox", "meraki", "mist", "fortinet", "paloalto"} {
		probes[kind] = ProbeFunc(func(ctx context.Context, r Request, c Credential) Outcome { return checkVendor(ctx, r, c, cfg) })
	}
	return probes
}

func vendorToken(c Credential, names ...string) string {
	for _, name := range names {
		if value := c.Get(name); value != "" {
			return value
		}
	}
	return ""
}

func checkVendor(ctx context.Context, r Request, c Credential, cfg Config) Outcome {
	headers := http.Header{"Accept": []string{"application/json"}}
	path := r.Options.Path
	method := http.MethodGet
	var body []byte
	var token string
	switch r.Kind {
	case "netbox":
		token = vendorToken(c, "api_token", "token")
		headers.Set("Authorization", "Token "+token)
		if path == "" {
			path = "/api/dcim/devices/"
		}
	case "meraki":
		token = vendorToken(c, "meraki_api_key", "api_key")
		headers.Set("X-Cisco-Meraki-API-Key", token)
		if path == "" {
			path = "/api/v1/organizations"
		}
	case "mist":
		token = vendorToken(c, "mist_api_token", "token")
		headers.Set("Authorization", "Token "+token)
		if path == "" {
			path = "/api/v1/self"
		}
	case "fortinet":
		token = vendorToken(c, "fortinet_api_token", "token")
		headers.Set("Authorization", "Bearer "+token)
		if path == "" {
			path = "/api/v2/monitor/system/status"
		}
	case "paloalto":
		token = vendorToken(c, "paloalto_api_key", "api_key")
		headers.Set("X-PAN-KEY", token)
		headers.Set("Accept", "application/xml")
		headers.Set("Content-Type", "application/x-www-form-urlencoded")
		if path == "" {
			path = "/api/"
		}
		method = http.MethodPost
		body = []byte(url.Values{"type": []string{"op"}, "cmd": []string{"<show><system><info></info></system></show>"}}.Encode())
	default:
		return failure(Configuration, "unsupported_protocol")
	}
	if token == "" || strings.ContainsAny(token, "\x00\r\n") {
		return failure(Configuration, "invalid_configuration")
	}
	endpoint, err := endpointURL(r, path)
	if err != nil {
		return failure(Configuration, "invalid_configuration")
	}
	client, err := newAPIClient(r, c, cfg)
	if err != nil {
		return failure(Configuration, "invalid_configuration")
	}
	defer client.close()
	controlHeaders := http.Header{}
	if method == http.MethodPost {
		controlHeaders.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	status, data, err := client.request(ctx, method, endpoint, controlHeaders, body)
	if err != nil {
		return apiFailure(err)
	}
	challenged := status == 401 || status == 403
	if r.Kind == "paloalto" && status == 200 {
		var response panResponse
		if xml.Unmarshal(data, &response) == nil && response.XMLName.Local == "response" && response.Status == "error" && (response.Code == "403" || response.Code == "16") {
			challenged = true
		}
	}
	if !challenged {
		if status >= 200 && status < 300 {
			return failure(Authentication, "public_endpoint")
		}
		return httpFailure(status, false)
	}
	status, data, err = client.request(ctx, method, endpoint, headers, body)
	if err != nil {
		return apiFailure(err)
	}
	if status < 200 || status >= 300 {
		return httpFailure(status, false)
	}
	if r.Kind == "paloalto" {
		var response panResponse
		if xml.Unmarshal(data, &response) != nil || response.XMLName.Local != "response" {
			return failure(Authentication, "protocol_error")
		}
		if response.Status != "success" {
			return failure(Authentication, "forbidden")
		}
	} else {
		var value any
		if json.Unmarshal(data, &value) != nil {
			return failure(Authentication, "protocol_error")
		}
		if r.Kind == "meraki" {
			if _, ok := value.([]any); !ok {
				return failure(Authentication, "protocol_error")
			}
		}
		if r.Kind == "fortinet" {
			object, ok := value.(map[string]any)
			if !ok {
				return failure(Authentication, "protocol_error")
			}
			if object["status"] != "success" {
				return failure(Authentication, "forbidden")
			}
		}
		if r.Kind == "netbox" || r.Kind == "mist" {
			if _, ok := value.(map[string]any); !ok {
				return failure(Authentication, "protocol_error")
			}
		}
	}
	out := authorized()
	out.Message = "Credentials accepted and the provider's selected read endpoint succeeded; other monitoring permissions were not checked."
	out.Checks = []Check{{Name: "provider_read", Stage: Authorization, State: Passed, Code: "read_access", Message: out.Message}}
	return out
}

type panResponse struct {
	XMLName xml.Name
	Status  string `xml:"status,attr"`
	Code    string `xml:"code,attr"`
}
