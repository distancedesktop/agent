package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestEncryptedWebSocketHandshakeAndControl(t *testing.T) {
	fb := &stopBackend{}
	prevBackend := activeBackend
	activeBackend = fb
	defer func() { activeBackend = prevBackend }()

	dir := t.TempDir()
	store, err := loadOrCreateDeviceStore(deviceStorePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	clientPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sessionKey := make([]byte, 32)
	if _, err := rand.Read(sessionKey); err != nil {
		t.Fatal(err)
	}
	device, err := store.addDeviceWithSessionKey(clientPub, "ws test", sessionKey)
	if err != nil {
		t.Fatal(err)
	}

	certHash := make([]byte, sha256.Size)
	if _, err := rand.Read(certHash); err != nil {
		t.Fatal(err)
	}
	spki := make([]byte, sha256.Size)
	if _, err := rand.Read(spki); err != nil {
		t.Fatal(err)
	}
	pairing := newPairingService(dir, store, func() []byte { return spki }, func() []byte { return certHash })
	server := httptest.NewServer(wsHandler(pairing, 55220, func() []byte { return certHash }, true))
	defer server.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	wsURL := "ws" + strings.TrimPrefix(server.URL, "http") + "/ws"
	conn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.CloseNow()

	clientNonce, err := randomBytes(16)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Write(ctx, websocket.MessageText, wsJSON(wsClientHello{
		Type:       "client-hello",
		DeviceID:   device.DeviceID,
		Nonce:      b64.EncodeToString(clientNonce),
		Encryption: wsEncryptionVersion,
	})); err != nil {
		t.Fatal(err)
	}
	var hello wsServerHello
	if err := readWSJSONText(ctx, conn, &hello); err != nil {
		t.Fatalf("read server hello: %v", err)
	}
	if hello.Type != "server-hello" || hello.Encryption != wsEncryptionVersion {
		t.Fatalf("bad server hello: %+v", hello)
	}
	serverNonce, err := decodeWSNonce(hello.Nonce)
	if err != nil {
		t.Fatal(err)
	}

	clientToServer, serverToClient, err := wsTrafficKeys(sessionKey, clientNonce, serverNonce)
	if err != nil {
		t.Fatal(err)
	}
	secure := &wsSecureChannel{conn: conn, sendAEAD: clientToServer, recvAEAD: serverToClient}
	serverNonceB64 := b64.EncodeToString(serverNonce)
	if err := secure.writeEncrypted(ctx, wsKindControl, wsJSON(wsClientAuth{
		Type:        "client-auth",
		ClientNonce: b64.EncodeToString(clientNonce),
		ServerNonce: serverNonceB64,
	})); err != nil {
		t.Fatal(err)
	}

	kind, payload, err := secure.readEncrypted(ctx)
	if err != nil {
		t.Fatalf("read server auth: %v", err)
	}
	if kind != wsKindControl {
		t.Fatalf("server auth kind %d", kind)
	}
	var auth wsServerAuth
	if err := json.Unmarshal(payload, &auth); err != nil {
		t.Fatal(err)
	}
	if auth.Type != "server-auth" || auth.ClientNonce != b64.EncodeToString(clientNonce) || auth.ServerNonce != serverNonceB64 {
		t.Fatalf("bad server auth: %+v", auth)
	}
	upgradeURL, _ := auth.WebTransport["url"].(string)
	if !strings.Contains(upgradeURL, "/wt?ticket=") {
		t.Fatalf("missing WebTransport upgrade ticket: %+v", auth.WebTransport)
	}
	if auth.WebTransport["fingerprint"] != hexString(certHash) {
		t.Fatalf("wrong upgrade fingerprint: %+v", auth.WebTransport)
	}

	if err := secure.writeEncrypted(ctx, wsKindControl, []byte(`{"type":"list-displays"}`)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		kind, payload, err = secure.readEncrypted(ctx)
		if err != nil {
			t.Fatalf("read control response: %v", err)
		}
		if kind != wsKindControl {
			t.Fatalf("control response kind %d", kind)
		}
		var msg struct {
			Type     string `json:"type"`
			Displays []struct {
				ID int `json:"id"`
			} `json:"displays"`
		}
		if err := json.Unmarshal(payload, &msg); err != nil {
			t.Fatal(err)
		}
		if msg.Type == "displays" {
			if len(msg.Displays) != 1 || msg.Displays[0].ID != 0 {
				t.Fatalf("unexpected displays: %s", payload)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for displays; last message %s", payload)
		}
	}
}

func TestEncryptedWebSocketAcceptsEarlierPairingSessionKey(t *testing.T) {
	dir := t.TempDir()
	store, err := loadOrCreateDeviceStore(deviceStorePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	clientPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	firstKey := make([]byte, 32)
	secondKey := make([]byte, 32)
	if _, err := rand.Read(firstKey); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(secondKey); err != nil {
		t.Fatal(err)
	}
	device, err := store.addDeviceWithSessionKey(clientPub, "ws test first address", firstKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.addDeviceWithSessionKey(clientPub, "ws test second address", secondKey); err != nil {
		t.Fatal(err)
	}

	certHash := make([]byte, sha256.Size)
	spki := make([]byte, sha256.Size)
	pairing := newPairingService(dir, store, func() []byte { return spki }, func() []byte { return certHash })
	server := httptest.NewServer(wsHandler(pairing, 55220, func() []byte { return certHash }, true))
	defer server.Close()
	wsURL := "ws" + strings.TrimPrefix(server.URL, "http") + "/ws"

	for name, key := range map[string][]byte{"first pairing key": firstKey, "second pairing key": secondKey} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, _, err := websocket.Dial(ctx, wsURL, nil)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer conn.CloseNow()
			clientNonce, err := randomBytes(16)
			if err != nil {
				t.Fatal(err)
			}
			if err := conn.Write(ctx, websocket.MessageText, wsJSON(wsClientHello{
				Type:       "client-hello",
				DeviceID:   device.DeviceID,
				Nonce:      b64.EncodeToString(clientNonce),
				Encryption: wsEncryptionVersion,
			})); err != nil {
				t.Fatal(err)
			}
			var hello wsServerHello
			if err := readWSJSONText(ctx, conn, &hello); err != nil {
				t.Fatal(err)
			}
			serverNonce, err := decodeWSNonce(hello.Nonce)
			if err != nil {
				t.Fatal(err)
			}
			clientToServer, serverToClient, err := wsTrafficKeys(key, clientNonce, serverNonce)
			if err != nil {
				t.Fatal(err)
			}
			secure := &wsSecureChannel{conn: conn, sendAEAD: clientToServer, recvAEAD: serverToClient}
			if err := secure.writeEncrypted(ctx, wsKindControl, wsJSON(wsClientAuth{
				Type:        "client-auth",
				ClientNonce: b64.EncodeToString(clientNonce),
				ServerNonce: b64.EncodeToString(serverNonce),
			})); err != nil {
				t.Fatal(err)
			}
			kind, payload, err := secure.readEncrypted(ctx)
			if err != nil {
				t.Fatalf("read server auth: %v", err)
			}
			if kind != wsKindControl {
				t.Fatalf("server auth kind %d", kind)
			}
			var auth wsServerAuth
			if err := json.Unmarshal(payload, &auth); err != nil {
				t.Fatal(err)
			}
			if auth.Type != "server-auth" {
				t.Fatalf("bad server auth: %+v", auth)
			}
		})
	}
}

func hexString(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = digits[v>>4]
		out[i*2+1] = digits[v&15]
	}
	return string(out)
}
