package transport

import (
	"bytes"
	"context"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
)

// sshPool keeps one SSH connection per target and credential. Every poll opens a session on it
// instead of paying a TCP connect and key exchange; a connection idle for sshIdle is closed, and a
// dead one is replaced on the next poll.
var sshPool = struct {
	sync.Mutex
	clients map[string]*pooledSSH
}{clients: map[string]*pooledSSH{}}

type pooledSSH struct {
	client *ssh.Client
	used   time.Time
}

const sshIdle = 5 * time.Minute

// SSH commands require a POSIX login shell: every word is quoted independently. A Raw command is the
// remote command line as it is.
func sshCommand(command Command) (string, error) {
	if command.Raw {
		if len(command.Args) > 0 || command.Program == "" || strings.ContainsAny(command.Program, "\x00\n") {
			return "", ErrCommand
		}
		return command.Program, nil
	}
	words := append([]string{command.Program}, command.Args...)
	for i, word := range words {
		if strings.ContainsRune(word, 0) {
			return "", ErrCommand
		}
		words[i] = "'" + strings.ReplaceAll(word, "'", `'"'"'`) + "'"
	}
	return strings.Join(words, " "), nil
}

func runSSH(ctx context.Context, target hostmonitor.Target, command Command, max int, c Credential) ([]byte, error) {
	if target.OS == "windows" {
		return nil, ErrUnsupported
	}
	remote, err := sshCommand(command)
	if err != nil {
		return nil, err
	}
	config, err := sshConfig(c)
	if err != nil {
		return nil, err
	}
	port := target.Port
	if port == 0 {
		port = 22
	}
	address := net.JoinHostPort(target.Address, strconv.Itoa(port))
	key := address + "|" + c.Username + "|" + credentialHash(c)
	for attempt := 0; ; attempt++ {
		client, err := sshClient(ctx, key, address, config)
		if err != nil {
			return nil, err
		}
		session, err := client.NewSession()
		if err != nil {
			dropSSH(key, client)
			if attempt == 0 && ctx.Err() == nil {
				continue // the pooled connection died (server restart, network blip): redial once
			}
			return nil, connectFailure(ctx, err)
		}
		return runSession(ctx, session, remote, command, max)
	}
}

func runSession(ctx context.Context, session *ssh.Session, remote string, command Command, max int) ([]byte, error) {
	defer session.Close()
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(runCtx, func() { _ = session.Signal(ssh.SIGKILL); session.Close() })
	defer stop()
	output, diagnostics := commandOutputs(command, max, cancel)
	session.Stdout, session.Stderr, session.Stdin = output, diagnostics, bytes.NewReader(command.Stdin)
	return outputResult(ctx, output, diagnostics, session.Run(remote))
}

// Host keys are not verified, like the Ceburu Host Agent's StrictHostKeyChecking=no: no known_hosts
// file is needed, and the login is the only thing that has to be right.
func sshConfig(c Credential) (*ssh.ClientConfig, error) {
	if c.Username == "" {
		return nil, ErrCredentials
	}
	var err error
	var auth []ssh.AuthMethod
	if c.PrivateKey != "" {
		var signer ssh.Signer
		if c.PrivateKeyPassphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(c.PrivateKey), []byte(c.PrivateKeyPassphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(c.PrivateKey))
		}
		if err != nil {
			return nil, ErrCredentials
		}
		auth = append(auth, ssh.PublicKeys(signer))
	}
	if c.Password != "" {
		auth = append(auth, ssh.Password(c.Password))
		// Many Linux hosts take a password only through PAM's keyboard-interactive method. It answers
		// every prompt with the password, as OpenSSH does with PreferredAuthentications=password,keyboard-interactive.
		auth = append(auth, ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
			answers := make([]string, len(questions))
			for i := range answers {
				answers[i] = c.Password
			}
			return answers, nil
		}))
	}
	if len(auth) == 0 {
		return nil, ErrCredentials
	}
	// #nosec G106 -- host keys are deliberately not verified, as the agent does
	return &ssh.ClientConfig{User: c.Username, Auth: auth, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 10 * time.Second}, nil
}

// sshClient returns the pooled connection for key, checking with a keepalive that one idle for a
// while still answers, or dials a new one.
func sshClient(ctx context.Context, key, address string, config *ssh.ClientConfig) (*ssh.Client, error) {
	sshPool.Lock()
	now := time.Now()
	for k, p := range sshPool.clients {
		if now.Sub(p.used) > sshIdle {
			p.client.Close()
			delete(sshPool.clients, k)
		}
	}
	pooled := sshPool.clients[key]
	if pooled != nil {
		idle := now.Sub(pooled.used)
		pooled.used = now
		sshPool.Unlock()
		if idle < 30*time.Second || alive(pooled.client) {
			return pooled.client, nil
		}
		dropSSH(key, pooled.client)
	} else {
		sshPool.Unlock()
	}
	client, err := dialSSH(ctx, address, config)
	if err != nil {
		return nil, err
	}
	sshPool.Lock()
	defer sshPool.Unlock()
	if other := sshPool.clients[key]; other != nil { // another poll dialed first: share its connection
		client.Close()
		return other.client, nil
	}
	sshPool.clients[key] = &pooledSSH{client: client, used: time.Now()}
	return client, nil
}

func dialSSH(ctx context.Context, address string, config *ssh.ClientConfig) (*ssh.Client, error) {
	conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, connectFailure(ctx, err)
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline := time.Now().Add(15 * time.Second)
	if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
		deadline = end
	}
	_ = conn.SetDeadline(deadline)
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, address, config)
	if err != nil {
		conn.Close()
		return nil, connectFailure(ctx, err)
	}
	_ = conn.SetDeadline(time.Time{})
	return ssh.NewClient(sshConn, chans, reqs), nil
}

// alive sends an OpenSSH keepalive; a silently dropped connection would otherwise hang the poll.
func alive(client *ssh.Client) bool {
	reply := make(chan error, 1)
	go func() { _, _, err := client.SendRequest("keepalive@openssh.com", true, nil); reply <- err }()
	select {
	case err := <-reply:
		return err == nil
	case <-time.After(5 * time.Second):
		return false
	}
}

func dropSSH(key string, client *ssh.Client) {
	client.Close()
	sshPool.Lock()
	if p := sshPool.clients[key]; p != nil && p.client == client {
		delete(sshPool.clients, key)
	}
	sshPool.Unlock()
}
