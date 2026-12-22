package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	"golang.org/x/crypto/ssh"
)

type fixedCredentials Credential

func (c fixedCredentials) Resolve(context.Context, string) (Credential, error) {
	return Credential(c), nil
}

func sshFixture(t *testing.T, output string) (hostmonitor.Target, Credential, <-chan string) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	config := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if string(p) != "testpass" {
			return nil, ErrCredentials
		}
		return nil, nil
	}}
	config.AddHostKey(signer)
	received := make(chan string, 4)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		server, chans, reqs, err := ssh.NewServerConn(conn, config)
		if err != nil {
			return
		}
		defer server.Close()
		go ssh.DiscardRequests(reqs)
		for newChannel := range chans {
			channel, requests, err := newChannel.Accept()
			if err != nil {
				return
			}
			for request := range requests {
				if request.Type != "exec" {
					request.Reply(false, nil)
					continue
				}
				var execRequest struct{ Command string }
				ssh.Unmarshal(request.Payload, &execRequest)
				request.Reply(true, nil)
				input, _ := io.ReadAll(channel)
				received <- execRequest.Command + "\n" + string(input)
				io.WriteString(channel, output)
				channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
				channel.Close()
				break // one exec per session; the connection stays open for the next one
			}
		}
	}()
	host, portText, _ := net.SplitHostPort(listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	return hostmonitor.Target{OS: "linux", Transport: "ssh", Address: host, Port: port, CredentialRefs: []string{"TEST"}}, Credential{Username: "testuser", Password: "testpass"}, received
}

func TestSSHForwardsQuotedArgumentsAndInput(t *testing.T) {
	target, c, received := sshFixture(t, "result")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := New(fixedCredentials(c)).Run(ctx, target, Command{Program: "python3", Args: []string{"-c", "print('ok')"}, Stdin: []byte("private input")}, 1024)
	if err != nil || string(out) != "result" {
		t.Fatalf("output %q error %v", out, err)
	}
	if got := <-received; got != "'python3' '-c' 'print('\"'\"'ok'\"'\"')'\nprivate input" {
		t.Fatalf("remote command %q", got)
	}
}

func TestRawCommandIsSentAsIsOnlyOverSSH(t *testing.T) {
	target, c, received := sshFixture(t, "result")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	executor := New(fixedCredentials(c))
	raw := Command{Program: "shell /usr/bin/python3 -u -", Raw: true, Stdin: []byte("print(1)")}
	if out, err := executor.Run(ctx, target, raw, 1024); err != nil || string(out) != "result" {
		t.Fatalf("output %q error %v", out, err)
	}
	if got := <-received; got != "shell /usr/bin/python3 -u -\nprint(1)" {
		t.Fatalf("remote command %q", got)
	}
	for _, bad := range []Command{{Program: "shell", Args: []string{"x"}, Raw: true}, {Program: "a\nb", Raw: true}} {
		if _, err := sshCommand(bad); !errors.Is(err, ErrCommand) {
			t.Fatalf("%+v: %v", bad, err)
		}
	}
	if _, err := executor.Run(ctx, hostmonitor.Target{Transport: "local"}, raw, 1024); !errors.Is(err, ErrCommand) {
		t.Fatalf("a raw command ran locally: %v", err)
	}
}

// Host keys are not verified (like the agent's StrictHostKeyChecking=no), so a server never seen
// before is accepted without any known_hosts file.
func TestSSHAcceptsAnyHostKey(t *testing.T) {
	target, c, _ := sshFixture(t, "ok")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	defer CloseIdle()
	if out, err := New(fixedCredentials(c)).Run(ctx, target, Command{Program: "id"}, 1024); err != nil || string(out) != "ok" {
		t.Fatalf("%q %v", out, err)
	}
}

func TestSSHBoundsOutput(t *testing.T) {
	target, c, _ := sshFixture(t, "0123456789")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := New(fixedCredentials(c)).Run(ctx, target, Command{Program: "id"}, 5)
	if err != ErrOutputLimit || len(out) != 5 {
		t.Fatalf("output %q error %v", out, err)
	}
}

// One SSH connection serves every poll of a target (the fixture accepts only one), and connection
// failures carry a precise health code.
func TestSSHReusesConnectionAndNamesFailures(t *testing.T) {
	target, c, _ := sshFixture(t, "ok")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	defer CloseIdle()
	for i := 0; i < 3; i++ {
		if out, err := New(fixedCredentials(c)).Run(ctx, target, Command{Program: "id"}, 1024); err != nil || string(out) != "ok" {
			t.Fatalf("run %d: %q %v", i, out, err)
		}
	}
	code := func(err error) string {
		var failure *hostmonitor.CollectionError
		if errors.As(err, &failure) {
			return failure.Code
		}
		return fmt.Sprint(err)
	}
	wrong, bad, _ := sshFixture(t, "")
	bad.Password = "wrong"
	if _, err := New(fixedCredentials(bad)).Run(ctx, wrong, Command{Program: "id"}, 1024); code(err) != "credential_check_failed" {
		t.Errorf("wrong password: %v", code(err))
	}
	closed := target
	listener, _ := net.Listen("tcp", "127.0.0.1:0")
	closed.Port = listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	if _, err := New(fixedCredentials(c)).Run(ctx, closed, Command{Program: "id"}, 1024); code(err) != "unreachable" {
		t.Errorf("closed port: %v", code(err))
	}
}

// A server that accepts only keyboard-interactive (PAM style) must still accept the password.
func keyboardOnlyServer(t *testing.T) hostmonitor.Target {
	t.Helper()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(key)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	config := &ssh.ServerConfig{KeyboardInteractiveCallback: func(_ ssh.ConnMetadata, ask ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
		answers, err := ask("", "", []string{"Password: "}, []bool{false})
		if err != nil || len(answers) != 1 || answers[0] != "testpass" {
			return nil, ErrCredentials
		}
		return nil, nil
	}}
	config.AddHostKey(signer)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		server, chans, reqs, err := ssh.NewServerConn(conn, config)
		if err != nil {
			return
		}
		defer server.Close()
		go ssh.DiscardRequests(reqs)
		for newChannel := range chans {
			channel, requests, err := newChannel.Accept()
			if err != nil {
				return
			}
			for request := range requests {
				if request.Type != "exec" {
					request.Reply(false, nil)
					continue
				}
				request.Reply(true, nil)
				io.ReadAll(channel)
				io.WriteString(channel, "ok")
				channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
				channel.Close()
				break
			}
		}
	}()
	host, portText, _ := net.SplitHostPort(listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	return hostmonitor.Target{OS: "linux", Transport: "ssh", Address: host, Port: port, CredentialRefs: []string{"TEST"}}
}

func TestSSHPasswordWorksThroughKeyboardInteractive(t *testing.T) {
	target := keyboardOnlyServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	defer CloseIdle()
	c := Credential{Username: "testuser", Password: "testpass"}
	if out, err := New(fixedCredentials(c)).Run(ctx, target, Command{Program: "id"}, 1024); err != nil || string(out) != "ok" {
		t.Fatalf("%q %v", out, err)
	}
}
