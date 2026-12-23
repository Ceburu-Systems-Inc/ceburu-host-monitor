package credtest

// Credential tests as the backend asks for them: a job names a kind, a target and the credential
// profile's fields, or a configured credential reference. RunJobs serves the running agent
// (service.TestCredentials) and returns results in credtest.exe's fields, which the backend reads.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CommandVersion is reported as exe_version; 1.x was the C++ credtest.exe.
const CommandVersion = "2.0.0"

const (
	maxJobs          = 1000
	jobWorkers       = 20
	defaultTimeoutMS = 20000
	minTimeoutMS     = 1000
	maxTimeoutMS     = 120000
)

// Job is one credential test. Config holds the credential profile's fields under the backend's names
// (username, password, private_key, passphrase, community, userName, authPassword, privPassword, ...).
// CredentialRef, when set, takes the secrets from the agent's credential provider instead of Config.
// TimeoutMS 0 means 20 s; others are clamped to 1-120 s.
type Job struct {
	ID            string            `json:"id,omitempty"`
	Kind          string            `json:"kind"`
	Target        string            `json:"target"`
	Port          int               `json:"port,omitempty"`
	TimeoutMS     int               `json:"timeout_ms,omitempty"`
	UseSSL        bool              `json:"use_ssl,omitempty"`
	CredentialRef string            `json:"credential_ref,omitempty"`
	Config        map[string]string `json:"config,omitempty"`
}

// A Job carries secrets: printing or logging one shows only what it tests.
func (j Job) String() string       { return "credential test " + j.Kind + " " + j.Target }
func (j Job) GoString() string     { return j.String() }
func (j Job) LogValue() slog.Value { return slog.StringValue(j.String()) }

// UnmarshalJSON reads a job as credtest.exe did: numbers and booleans may be strings, the port may
// be in config, and timeout_ms is clamped to 1-120 s.
func (j *Job) UnmarshalJSON(data []byte) error {
	fields := map[string]json.RawMessage{}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if decoder.Decode(&fields) != nil || fields == nil {
		return errors.New("the request must be a JSON object")
	}
	*j = Job{ID: jsonText(fields["id"]), Kind: jsonText(fields["kind"]), Target: jsonText(fields["target"]), Port: jsonInt(fields["port"], 0),
		UseSSL: jsonBool(fields["use_ssl"]), CredentialRef: jsonText(fields["credential_ref"]), Config: map[string]string{}}
	if raw, ok := fields["timeout_ms"]; ok {
		j.TimeoutMS = clampTimeout(jsonInt(raw, defaultTimeoutMS))
	}
	if raw, ok := fields["config"]; ok {
		values := map[string]json.RawMessage{}
		d := json.NewDecoder(bytes.NewReader(raw))
		d.UseNumber()
		if d.Decode(&values) == nil {
			for k, v := range values {
				j.Config[k] = jsonText(v)
			}
		}
	}
	return nil
}

func clampTimeout(ms int) int { return min(max(ms, minTimeoutMS), maxTimeoutMS) }

// RunJobs tests the jobs and returns one result per job, in the same order. A job that cannot run
// gets an "error" result; err is set only when the batch itself is unusable. credentials resolves
// CredentialRef (nil allows inline credentials only). Every job ends when ctx does.
func RunJobs(ctx context.Context, jobs []Job, credentials Credentials) ([]JobResult, error) {
	if len(jobs) > maxJobs {
		return nil, fmt.Errorf("a batch holds at most %d jobs", maxJobs)
	}
	seen := map[string]bool{}
	results := make([]JobResult, len(jobs))
	var ready []preparedJob
	var at []int
	for i, j := range jobs {
		if j.ID != "" && seen[j.ID] {
			return nil, errors.New("duplicate job id " + strconv.Quote(j.ID))
		}
		seen[j.ID] = true
		job, bad := prepareJob(ctx, j, i, credentials)
		if bad != "" {
			results[i] = refusal("error", "Bad request: "+bad).withID(j.ID).finish(time.Now(), nil)
			continue
		}
		ready, at = append(ready, job), append(at, i)
	}
	if err := runPrepared(ctx, ready, func(k int, r JobResult) { results[at[k]] = r }); err != nil {
		return nil, err
	}
	return results, nil
}

// preparedJob is a job as a checker request, or decided without contacting the device (early).
type preparedJob struct {
	id                  string
	request             Request
	credential          Credential
	secrets             []string
	early               *JobResult
	user, method, level string
}

// secretFields are the profile fields that hold secrets: masked in results, replaced by a reference.
var secretFields = []string{"password", "passphrase", "private_key", "community", "authPassword", "privPassword", "secret", "enable_password"}

// referenceFields names the profile fields each field of a resolved credential fills.
var referenceFields = map[string][]string{
	"username": {"username", "userName"}, "password": {"password"}, "private_key": {"private_key"}, "private_key_passphrase": {"passphrase"},
	"snmp_community": {"community"}, "snmp_auth_password": {"authPassword"}, "snmp_privacy_password": {"privPassword"},
}

// prepareJob turns a job into a checker request. bad explains a job that cannot run at all.
func prepareJob(ctx context.Context, j Job, index int, credentials Credentials) (job preparedJob, bad string) {
	job.id = j.ID
	config := maps.Clone(j.Config)
	if config == nil {
		config = map[string]string{}
	}
	target := strings.TrimSpace(j.Target)
	if target == "" {
		return job, "target is required"
	}
	port := j.Port
	if port == 0 {
		port = jsonInt([]byte(strconv.Quote(config["port"])), 0)
	}
	if port < 0 || port > 65535 {
		return job, "port must be between 1 and 65535"
	}
	timeout := defaultTimeoutMS
	if j.TimeoutMS != 0 {
		timeout = clampTimeout(j.TimeoutMS)
	}
	var unresolved *JobResult
	if j.CredentialRef != "" {
		unresolved = useReference(ctx, j.CredentialRef, config, credentials)
	}
	for _, key := range secretFields {
		if config[key] != "" {
			job.secrets = append(job.secrets, config[key])
		}
	}
	job.request = Request{ID: "job-" + strconv.Itoa(index), Kind: Kind(j.Kind), Target: target, Port: port, CredentialRef: "job-" + strconv.Itoa(index), TimeoutMS: timeout}
	credential := map[string]string{}
	switch j.Kind {
	case "snmp":
		job.early = prepareSNMP(&job, config, credential)
	case "ssh":
		job.early = prepareSSH(&job, config, credential)
	case "winrm":
		job.early = prepareWinRM(&job, config, credential, j.UseSSL)
	case "esxi", "vcenter":
		name := "ESXi"
		job.request.Kind = ESXi
		if j.Kind == "vcenter" {
			name, job.request.Kind = "vCenter", VCenter
		}
		job.early = prepareLogin(&job, config, credential, "The "+name+" credential needs a username and a password.")
		job.request.Options.TLSMode = "unverified"
		job.request.Options.AllowInsecure = true
		job.request.Options.AuthMethod = "password"
	default:
		r := refusal("not_supported", "Credentials of kind '"+j.Kind+"' cannot be tested against an address.")
		job.early = &r
	}
	if unresolved != nil && (job.early == nil || job.early.Status == "invalid_credential") {
		job.early = unresolved
	}
	if job.early == nil && validateRequest(job.request) != nil {
		return job, "the target must be a host name or an IP address, and options must be single-line text"
	}
	job.credential = NewCredential(credential)
	return job, ""
}

// useReference replaces the job's secrets, and its username when the reference has one, with the
// credential the reference names. The reference's secrets never come from the request.
func useReference(ctx context.Context, ref string, config map[string]string, credentials Credentials) *JobResult {
	if credentials == nil {
		return refusalPtr("invalid_credential", "Credential references cannot be resolved here.")
	}
	c, err := credentials.Resolve(ctx, ref)
	if err != nil || !validCredential(c) {
		return refusalPtr("invalid_credential", "The credential reference "+strconv.Quote(ref)+" could not be resolved.")
	}
	for _, key := range secretFields {
		delete(config, key)
	}
	for field, names := range referenceFields {
		if value := c.Get(field); value != "" {
			for _, name := range names {
				config[name] = value
			}
		}
	}
	return nil
}

func normalised(value string) string {
	return strings.ToUpper(strings.NewReplacer(" ", "", "_", "", ",", "", "-", "", "\t", "").Replace(value))
}

func prepareSNMP(job *preparedJob, config, credential map[string]string) *JobResult {
	o := &job.request.Options
	o.AllowInsecure = true // v1/v2c and the weaker v3 levels are customer choices
	switch normalised(config["version"]) {
	case "V3", "3", "SNMPV3":
	case "V1", "1", "SNMPV1":
		o.SNMPVersion = "1"
	case "V2C", "2C", "V2", "2", "SNMPV2C":
		o.SNMPVersion = "2c"
	default: // "V1/V2" (the profile default) or unset: v2c, then v1
		o.SNMPVersion = "2c/1"
	}
	if o.SNMPVersion != "" {
		job.method = map[string]string{"1": "v1", "2c": "v2c", "2c/1": "v2c"}[o.SNMPVersion]
		if config["community"] == "" {
			return refusalPtr("invalid_credential", "The SNMP credential has no community string.")
		}
		credential["snmp_community"] = config["community"]
		return nil
	}
	o.SNMPVersion = "3"
	job.user = config["userName"]
	if job.user == "" {
		return refusalPtr("invalid_credential", "The SNMPv3 credential has no user name.")
	}
	credential["username"] = job.user
	security := config["security"]
	if security == "" {
		security = "No Auth No Priv"
	}
	switch normalised(security) {
	case "NOAUTHNOPRIV":
		o.SecurityLevel, job.level = "noauthnopriv", "noauth"
	case "AUTHNOPRIV":
		o.SecurityLevel, job.level = "authnopriv", "auth"
	case "AUTHPRIV":
		o.SecurityLevel, job.level = "authpriv", "authpriv"
	default:
		return refusalPtr("invalid_credential", "Unknown SNMPv3 security level '"+config["security"]+"'.")
	}
	if o.SecurityLevel == "noauthnopriv" {
		return nil
	}
	auth := normalised(config["authAlgorithm"])
	if auth == "" {
		auth = "SHA"
	}
	switch auth {
	case "MD5", "SHA", "SHA1", "SHA224", "SHA256", "SHA384", "SHA512":
		o.AuthProtocol = auth
	default:
		return refusalPtr("invalid_credential", "Unknown SNMPv3 auth algorithm '"+config["authAlgorithm"]+"'.")
	}
	if config["authPassword"] == "" {
		return refusalPtr("invalid_credential", "The SNMPv3 credential needs an auth password for this security level.")
	}
	credential["snmp_auth_password"] = config["authPassword"]
	if o.SecurityLevel == "authnopriv" {
		return nil
	}
	privacy := normalised(config["privAlgorithm"])
	if privacy == "" {
		privacy = "AES"
	}
	if _, ok := snmpPrivacy[privacy]; !ok || privacy == "" {
		return refusalPtr("invalid_credential", "Unknown SNMPv3 privacy algorithm '"+config["privAlgorithm"]+"'.")
	}
	o.PrivacyProtocol = privacy
	if config["privPassword"] == "" {
		return refusalPtr("invalid_credential", "The SNMPv3 credential needs a privacy password for this security level.")
	}
	credential["snmp_privacy_password"] = config["privPassword"]
	return nil
}

func prepareSSH(job *preparedJob, config, credential map[string]string) *JobResult {
	job.user = config["username"]
	if job.user == "" || len(job.user) > 128 {
		return refusalPtr("invalid_credential", "The SSH username is missing or too long.")
	}
	credential["username"] = job.user
	o := &job.request.Options
	o.AllowInsecure = true // no known_hosts in a credential profile: record the key instead
	method := strings.ToLower(strings.TrimSpace(config["auth_method"]))
	switch method {
	case "password":
	case "private_key", "privatekey", "key", "publickey", "public_key":
		method = "private_key"
	default: // unset or unrecognised: use the material the profile holds
		method = "password"
		if strings.TrimSpace(config["private_key"]) != "" {
			method = "private_key"
		}
	}
	if method == "password" {
		job.method = "password"
		if config["password"] == "" {
			return refusalPtr("invalid_credential", "The SSH credential uses password sign-in but has no password.")
		}
		credential["password"] = config["password"]
	} else {
		job.method = "key"
		if strings.TrimSpace(config["private_key"]) == "" {
			return refusalPtr("invalid_credential", "The SSH credential uses a key but has no private key.")
		}
		credential["private_key"] = config["private_key"]
		if config["passphrase"] != "" {
			credential["private_key_passphrase"] = config["passphrase"]
		}
	}
	o.AuthMethod = method
	return nil
}

func prepareWinRM(job *preparedJob, config, credential map[string]string, useSSL bool) *JobResult {
	o := &job.request.Options
	o.AllowInsecure = true
	switch strings.ToLower(strings.TrimSpace(config["transport"])) {
	case "https":
		useSSL = true
	case "http":
		useSSL = false
	}
	if useSSL {
		o.TLSMode = "unverified"
		if job.request.Port == 0 || job.request.Port == 5985 {
			job.request.Port = 5986
		}
		job.method = "https"
	} else {
		o.TLSMode = "disable"
		if job.request.Port == 0 || job.request.Port == 5986 {
			job.request.Port = 5985
		}
		job.method = "http"
	}
	if domain := strings.TrimSpace(config["domain"]); domain != "*" {
		o.Domain = domain
	}
	if early := prepareLogin(job, config, credential, "The WinRM credential needs a username and a password."); early != nil {
		return early
	}
	if o.Domain != "" && !strings.ContainsAny(job.user, "\\@") {
		job.user = o.Domain + "\\" + job.user
	}
	return nil
}

func prepareLogin(job *preparedJob, config, credential map[string]string, missing string) *JobResult {
	job.user = config["username"]
	if job.user == "" || config["password"] == "" {
		return refusalPtr("invalid_credential", missing)
	}
	credential["username"], credential["password"] = job.user, config["password"]
	return nil
}

// runPrepared passes each job's result to emit as it finishes. It never checks one account on one
// device twice at once, so a wrong password cannot trip a lockout faster than single tests.
func runPrepared(ctx context.Context, jobs []preparedJob, emit func(index int, r JobResult)) error {
	credentials := map[string]Credential{}
	for _, job := range jobs {
		credentials[job.request.CredentialRef] = job.credential
	}
	checker, err := New(Config{Workers: jobWorkers, MaxRequests: maxJobs, Timeout: maxTimeoutMS * time.Millisecond, MaxResponseBytes: 1 << 20},
		CredentialsFunc(func(_ context.Context, ref string) (Credential, error) {
			if c, ok := credentials[ref]; ok {
				return c, nil
			}
			return Credential{}, errors.New("unknown credential")
		}), Builtins(DefaultConfig()))
	if err != nil {
		return err
	}
	var order []string
	groups := map[string][]int{}
	for i, job := range jobs {
		key := string(job.request.Kind) + "\x00" + strings.ToLower(job.request.Target) + "\x00" + strings.ToLower(job.user)
		if _, ok := groups[key]; !ok {
			order = append(order, key)
		}
		groups[key] = append(groups[key], i)
	}
	queue := make(chan []int)
	var wg sync.WaitGroup
	for range min(jobWorkers, len(order)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for group := range queue {
				for _, i := range group {
					emit(i, runJob(ctx, checker, jobs[i]))
				}
			}
		}()
	}
	for _, key := range order {
		queue <- groups[key]
	}
	close(queue)
	wg.Wait()
	return nil
}

// runJob tests one job. A panic becomes an inconclusive result instead of ending the agent.
func runJob(ctx context.Context, checker *Checker, job preparedJob) JobResult {
	started := time.Now()
	panicked := JobResult{Status: "raw", Stage: "local", Reason: "credtest failed: " + messages["probe_panic"], Code: "probe_panic", Message: messages["probe_panic"], Category: "inconclusive"}
	result := recovered(panicked, func() JobResult {
		if job.early != nil {
			return *job.early
		}
		return legacyResult(job, checker.Check(ctx, job.request))
	})
	return result.withID(job.id).finish(started, job.secrets)
}

// recovered returns fn's value, or fallback if fn panics. It guards the goroutines a credential test
// starts, which Checker.Check's own recovery does not cover.
func recovered[T any](fallback T, fn func() T) (out T) {
	defer func() {
		if recover() != nil {
			out = fallback
		}
	}()
	return fn()
}

// JobResult is one job's result in credtest.exe's fields, which the backend reads, plus the
// checker's category, code, message and details.
type JobResult struct {
	Status       string            `json:"status"`
	Reason       string            `json:"reason"`
	Stage        string            `json:"stage,omitempty"`
	TCP          string            `json:"tcp,omitempty"`
	SNMP         string            `json:"snmp,omitempty"`
	Port         int               `json:"port,omitempty"`
	Method       string            `json:"method,omitempty"`
	Version      string            `json:"version,omitempty"`
	Variant      string            `json:"variant,omitempty"`
	HTTP         int               `json:"http,omitempty"`
	WinHTTPError int               `json:"winhttp_error,omitempty"`
	Msg          string            `json:"msg,omitempty"`
	OID          string            `json:"oid,omitempty"`
	Invalid      bool              `json:"invalid,omitempty"`
	Category     string            `json:"category,omitempty"`
	Code         string            `json:"code,omitempty"`
	Message      string            `json:"message,omitempty"`
	Details      map[string]string `json:"details,omitempty"`
	MS           int64             `json:"ms"`
	ExeVersion   string            `json:"exe_version"`
	ID           string            `json:"id,omitempty"`
}

func refusal(status, reason string) JobResult {
	category := map[string]string{"invalid_credential": "configuration", "not_supported": "unsupported", "error": "configuration"}[status]
	code := map[string]string{"invalid_credential": "invalid_configuration", "not_supported": "unsupported_protocol", "error": "invalid_request"}[status]
	return JobResult{Status: status, Reason: reason, Category: category, Code: code, Message: reason}
}
func refusalPtr(status, reason string) *JobResult { r := refusal(status, reason); return &r }
func (r JobResult) withID(id string) JobResult    { r.ID = id; return r }

// finish stamps the duration and version, and masks every secret the job carried in each text field.
func (r JobResult) finish(started time.Time, secrets []string) JobResult {
	r.MS = time.Since(started).Milliseconds()
	r.ExeVersion = CommandVersion
	mask := func(s string) string {
		for _, secret := range secrets {
			s = redactSecret(s, secret, "********")
		}
		return s
	}
	r.Reason, r.Msg, r.Message, r.OID = mask(r.Reason), mask(r.Msg), mask(r.Message), mask(r.OID)
	if r.Details != nil {
		details := make(map[string]string, len(r.Details))
		for k, v := range r.Details {
			details[k] = mask(v)
		}
		r.Details = details
	}
	return r
}

// legacyResult maps an Outcome to credtest.exe's fields, which the backend reads.
func legacyResult(job preparedJob, result Result) JobResult {
	o := result.Outcome
	r := JobResult{Status: "raw", Port: job.request.Port, Code: o.Code, Message: o.Message, Details: o.Details, Category: category(o)}
	detail := func(k string) string { return o.Details[k] }
	if status, err := strconv.Atoi(detail("http_status")); err == nil {
		r.HTTP = status
	}
	kind := job.request.Kind
	if r.Port == 0 {
		r.Port = map[Kind]int{SNMP: 161, SSH: 22, ESXi: 443, VCenter: 443}[kind]
	}
	switch {
	case o.Code == "canceled" || o.Code == "probe_panic":
		r.Stage, r.Reason = "local", "credtest failed: "+o.Message
		return r
	case o.Stage == Configuration && strings.HasPrefix(o.Code, "key_"):
		r.Stage, r.Method, r.Reason = "ssh", job.method, "load key failed: "+o.Message
		return r
	case o.Code == "unsupported_authentication" || o.Code == "unsupported_protocol":
		return withCode(refusal("not_supported", o.Message), o)
	case o.Stage == Configuration:
		return withCode(refusal("invalid_credential", o.Message), o)
	case o.Stage == Connectivity && detail("step") == "connect":
		state := map[string]string{"connection_refused": "refused", "timeout": "timeout", "dns_failed": "unreachable", "host_unreachable": "unreachable"}[o.Code]
		if state == "" {
			state = "error"
		}
		r.Stage, r.TCP, r.Reason = "tcp", state, "tcp "+state
		return r
	}
	switch kind {
	case SNMP:
		return snmpLegacy(job, o, r)
	case SSH:
		return sshLegacy(job, o, r)
	case WinRM:
		return winrmLegacy(job, o, r)
	default:
		return esxiLegacy(job, o, r)
	}
}

func withCode(r JobResult, o Outcome) JobResult {
	r.Code, r.Message, r.Details = o.Code, o.Message, o.Details
	return r
}

func category(o Outcome) string {
	switch {
	case o.Authentication == Passed && o.Authorization == Failed:
		return "authorization"
	case o.Authentication == Passed && o.Authorization != Unknown:
		return "success"
	case o.Authentication == Failed:
		return "authentication"
	case o.Code == "method_not_offered" || o.Code == "unsupported_algorithm" || o.Code == "unsupported_authentication" || o.Code == "unsupported_protocol":
		return "unsupported"
	case o.Code == "forbidden":
		return "authorization"
	case o.Stage == Configuration || o.Code == "unexpected_service":
		return "configuration"
	case o.Stage == Connectivity || o.Stage == Trust:
		return "connectivity"
	}
	return "inconclusive"
}

func snmpLegacy(job preparedJob, o Outcome, r JobResult) JobResult {
	version := o.Details["snmp_version"]
	accepted := "SNMP " + version + " community accepted"
	if version == "v3" {
		accepted = "SNMPv3 user " + job.user + " accepted (" + job.level + ")"
		r.Variant = "std"
		if extension := o.Details["key_extension"]; extension == "blumenthal" || extension == "reeder" {
			r.Variant = extension
		}
	} else {
		r.Version = version
	}
	switch {
	case o.Authentication == Passed && o.Authorization == Failed, o.Code == "forbidden":
		r.Status, r.Reason = "success", accepted+", but the device's access policy denies reading the test object ("+o.Details["snmp_error"]+")"
		return r
	case o.Authentication == Passed:
		r.Status, r.Reason = "success", accepted
		return r
	}
	why := o.Details["snmp_report"]
	if why == "" {
		why = map[string]string{"timeout": "noresponse", "connection_refused": "refused", "dns_failed": "unreachable", "host_unreachable": "unreachable", "protocol_error": "badpdu"}[o.Code]
	}
	if why == "" {
		why = "error"
	}
	r.Stage, r.SNMP, r.OID, r.Reason = "snmp", why, o.Details["oid"], "snmp "+why
	if o.Code == "dns_failed" {
		r.Msg = "cannot resolve " + job.request.Target
	}
	r.Version, r.Variant = "", ""
	return r
}

func sshLegacy(job preparedJob, o Outcome, r JobResult) JobResult {
	r.Method = job.method
	if o.Authentication == Passed {
		r.Status, r.Reason = "success", "Signed in as "+job.user
		return r
	}
	r.Stage = "ssh"
	switch o.Code {
	case "authentication_failed":
		r.Reason = "Permission denied (authentication failed)"
		if job.method == "key" {
			r.Reason = "Permission denied (publickey)"
		}
	case "method_not_offered":
		r.Status = "not_supported"
		r.Reason = "The SSH server does not allow " + job.method + " sign-in for this account (it offers: " + o.Details["offered_methods"] + ")."
		r.Stage = ""
	case "additional_verification":
		r.Reason = "The SSH server asked for an extra sign-in step (for example a one-time code) that the test cannot complete; the password was not rejected by the test."
	case "public_endpoint":
		r.Reason = "The SSH server accepted the session without checking the credential; the credential is not proven."
	case "timeout":
		r.Reason = "ssh timed out"
	case "unsupported_algorithm":
		if o.Details["algorithm"] == "key exchange" {
			r.Reason = "no matching key exchange method found (server offers: " + o.Details["server_algorithms"] + ")"
		} else {
			r.Reason = "no matching algorithm found for " + o.Details["algorithm"] + " (server offers: " + o.Details["server_algorithms"] + ")"
		}
	default:
		r.Reason = o.Message
	}
	return r
}

func winrmLegacy(job preparedJob, o Outcome, r JobResult) JobResult {
	if o.Authentication == Passed && o.Authorization != Failed && o.Code != "protocol_error" {
		r.Status, r.Reason = "success", "Signed in as "+job.user+" (WinRM shell opened over "+job.method+")"
		r.HTTP = 0
		return r
	}
	r.Stage = "session"
	switch o.Code {
	case "authentication_failed":
		if o.Details["auth_scheme"] == "kerberos" {
			r.HTTP = 0
			what := map[string]string{
				"unknown user": "the domain does not know this user",
				"account disabled, locked out or outside its logon hours": "the account is disabled, locked out or outside its logon hours",
				"password expired": "the account's password has expired",
			}[o.Details["reason"]]
			if what == "" {
				what = "the domain controller rejected the username or password"
			}
			r.Reason = "Access is denied: " + what + " (Kerberos " + o.Details["kdc_error"] + ")."
			break
		}
		r.HTTP = 401
		r.Reason = "Access is denied: the host rejected the username or password (HTTP 401)."
	case "permission_denied", "forbidden":
		fault := o.Details["fault"]
		if fault == "" {
			fault = "the account may not use WinRM (it needs to be an administrator or in Remote Management Users)"
		}
		r.Reason = "Access is denied: " + fault
	case "protocol_error":
		if fault := o.Details["fault"]; fault != "" {
			r.Reason = "WS-Man fault (HTTP " + strconv.Itoa(r.HTTP) + "): " + fault
		} else {
			r.Reason = "WinRM request failed: " + o.Message + detailSuffix(o)
		}
	case "unexpected_service":
		r.Reason = "The port answered HTTP " + strconv.Itoa(r.HTTP) + " but is not a WSMan endpoint."
	case "method_not_offered":
		r.Status, r.Stage = "not_supported", ""
		r.Reason = "The WinRM listener does not accept NTLM (Negotiate) sign-in (it offers: " + o.Details["offered_methods"] + ")"
		if note := o.Details["kerberos_fallback"]; note != "" {
			r.Reason += " and Kerberos could not be used: " + note
		} else {
			r.Reason += "; Kerberos needs a domain account (DOMAIN\\user or user@domain) and the host's DNS name, not an IP address"
		}
		r.Reason += "."
	case "public_endpoint":
		r.Reason = "The WinRM listener accepted the request without checking the credential; the credential is not proven."
	default:
		r.Stage = "http"
		code, text := winhttpEquivalent(o.Code)
		r.WinHTTPError, r.Reason = code, "WinRM request failed: "+text
	}
	return r
}

func esxiLegacy(job preparedJob, o Outcome, r JobResult) JobResult {
	if o.Authentication == Passed {
		r.Status, r.Reason = "success", "Signed in as "+job.user
		return r
	}
	switch o.Code {
	case "authentication_failed", "forbidden", "permission_denied", "protocol_error":
		r.Stage, r.Invalid = "login", o.Code == "authentication_failed"
		r.Reason = o.Details["fault"]
		if r.Reason == "" {
			r.Reason = o.Message
		}
	case "unexpected_service":
		r.Stage, r.Reason = "http", "The address answered, but not as a vSphere API endpoint ("+o.Details["reason"]+")"
		if apiType := o.Details["api_type"]; apiType != "" {
			r.Reason = "The address is a vSphere endpoint of type " + apiType + " (an ESXi host), not a vCenter Server; the password was not sent."
		}
	default:
		r.Stage = "http"
		_, r.Reason = winhttpEquivalent(o.Code)
	}
	return r
}

// winhttpEquivalent keeps credtest.exe's WinHTTP wording, which the backend matches.
func winhttpEquivalent(code string) (int, string) {
	switch code {
	case "timeout":
		return 12002, "The operation timed out"
	case "tls_failed", "trust_failed":
		return 12175, "A security error occurred"
	case "dns_failed":
		return 12007, "The server name or address could not be resolved"
	case "connection_refused", "host_unreachable":
		return 12029, "A connection with the server could not be established"
	case "response_limit":
		return 0, messages["response_limit"]
	}
	return 12030, "The connection with the server was terminated abnormally"
}

func detailSuffix(o Outcome) string {
	if reason := o.Details["reason"]; reason != "" {
		return " (" + reason + ")"
	}
	return ""
}

// jsonText reads a JSON string, number or boolean as text.
func jsonText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var n json.Number
	if json.Unmarshal(raw, &n) == nil {
		return n.String()
	}
	var b bool
	if json.Unmarshal(raw, &b) == nil {
		return strconv.FormatBool(b)
	}
	return ""
}

func jsonInt(raw json.RawMessage, fallback int) int {
	text := strings.TrimSpace(jsonText(raw))
	if text == "" {
		return fallback
	}
	f, err := strconv.ParseFloat(text, 64)
	if err != nil || f != f || f > 1e9 || f < -1e9 {
		return fallback
	}
	return int(f)
}

func jsonBool(raw json.RawMessage) bool {
	switch strings.ToLower(jsonText(raw)) {
	case "true", "1", "yes":
		return true
	}
	return false
}
