package main

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func dialE2EWebsocket(t *testing.T, serverURL string, client *e2eTestClient) (*websocket.Conn, func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	wsURL := "ws" + strings.TrimPrefix(serverURL, "http") + "/ws"
	conn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if err := conn.Write(ctx, websocket.MessageText, client.clientHelloRaw); err != nil {
		t.Fatal(err)
	}
	typ, serverHelloRaw, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read server hello: %v", err)
	}
	if typ != websocket.MessageText {
		t.Fatalf("server hello websocket type %d", typ)
	}
	clientAuth := client.finishHandshake(serverHelloRaw)
	if err := conn.Write(ctx, websocket.MessageBinary, clientAuth); err != nil {
		t.Fatal(err)
	}
	typ, serverAuth, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read server auth: %v", err)
	}
	if typ != websocket.MessageBinary {
		t.Fatalf("server auth websocket type %d", typ)
	}
	client.verifyServerAuth(serverAuth)
	return conn, func() { conn.CloseNow() }
}

func wsWriteControl(t *testing.T, conn *websocket.Conn, client *e2eTestClient, payload string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := conn.Write(ctx, websocket.MessageBinary, client.sealControl([]byte(payload))); err != nil {
		t.Fatal(err)
	}
}

func wsReadControl(t *testing.T, conn *websocket.Conn, client *e2eTestClient) map[string]any {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	typ, envelope, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read control: %v", err)
	}
	if typ != websocket.MessageBinary {
		t.Fatalf("control websocket type %d", typ)
	}
	payload := client.openControl(envelope)
	var msg map[string]any
	if err := json.Unmarshal(payload, &msg); err != nil {
		t.Fatalf("control json %s: %v", payload, err)
	}
	return msg
}

func TestE2EWebSocketHandshakeSelectionAndControl(t *testing.T) {
	fb := &stopBackend{}
	prevBackend := activeBackend
	activeBackend = fb
	defer func() { activeBackend = prevBackend }()

	store, agentPub := makeE2ETestStore(t)
	pairingKey := make([]byte, 32)
	for i := range pairingKey {
		pairingKey[i] = byte(i + 1)
	}
	client := newE2ETestClient(t, agentPub, pairingKey, "cs_ws_test", "attempt_ws_test")
	addE2ETestDevice(t, store, client)

	server := httptest.NewServer(wsHandler(nil, 0, nil, false))
	defer server.Close()
	conn, cleanup := dialE2EWebsocket(t, server.URL, client)
	defer cleanup()

	wsWriteControl(t, conn, client, `{"type":"select-attempt","client_session_id":"cs_ws_test","attempt_id":"attempt_ws_test"}`)
	msg := wsReadControl(t, conn, client)
	if msg["type"] != "selected" || msg["client_session_id"] != "cs_ws_test" || msg["attempt_id"] != "attempt_ws_test" {
		t.Fatalf("bad selected response: %v", msg)
	}
	msg = wsReadControl(t, conn, client)
	if msg["type"] != "displays" {
		t.Fatalf("got %v, want displays", msg)
	}

	wsWriteControl(t, conn, client, `{"type":"list-displays"}`)
	msg = wsReadControl(t, conn, client)
	if msg["type"] != "displays" {
		t.Fatalf("got %v, want displays", msg)
	}

	// A lost selected response may be retried by retransmitting the identical
	// selection on the same channel; the agent answers selected idempotently.
	wsWriteControl(t, conn, client, `{"type":"select-attempt","client_session_id":"cs_ws_test","attempt_id":"attempt_ws_test"}`)
	msg = wsReadControl(t, conn, client)
	if msg["type"] != "selected" || msg["client_session_id"] != "cs_ws_test" || msg["attempt_id"] != "attempt_ws_test" {
		t.Fatalf("bad idempotent selected response: %v", msg)
	}
}

func TestE2EWebSocketAcceptsEarlierPairingSessionKey(t *testing.T) {
	store, agentPub := makeE2ETestStore(t)
	firstKey := make([]byte, 32)
	secondKey := make([]byte, 32)
	for i := range firstKey {
		firstKey[i] = byte(i + 1)
		secondKey[i] = byte(i + 101)
	}
	seedClient := newE2ETestClient(t, agentPub, firstKey, "cs_seed", "attempt_seed")
	addE2ETestDevice(t, store, seedClient)
	if _, err := store.addDeviceWithSessionKey(seedClient.clientPub, "second address", secondKey); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(wsHandler(nil, 0, nil, false))
	defer server.Close()

	for name, key := range map[string][]byte{"first pairing key": firstKey, "second pairing key": secondKey} {
		t.Run(name, func(t *testing.T) {
			client := newE2ETestClient(t, agentPub, key, "cs_"+strings.ReplaceAll(name, " ", "_"), "attempt_"+strings.ReplaceAll(name, " ", "_"))
			// Use the same long-term device identity while varying the pairing instance key.
			client.clientPriv = seedClient.clientPriv
			client.clientPub = seedClient.clientPub
			client.deviceID = seedClient.deviceID
			var hello e2eClientHello
			if err := json.Unmarshal(client.clientHelloRaw, &hello); err != nil {
				t.Fatal(err)
			}
			hello.DeviceID = seedClient.deviceID
			var err error
			client.clientHelloRaw, err = json.Marshal(hello)
			if err != nil {
				t.Fatal(err)
			}
			_, cleanup := dialE2EWebsocket(t, server.URL, client)
			defer cleanup()
		})
	}
}

func TestE2EWebSocketRejectsWrongTranscriptAuth(t *testing.T) {
	store, agentPub := makeE2ETestStore(t)
	pairingKey := make([]byte, 32)
	client := newE2ETestClient(t, agentPub, pairingKey, "cs_bad", "attempt_bad")
	addE2ETestDevice(t, store, client)
	server := httptest.NewServer(wsHandler(nil, 0, nil, false))
	defer server.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	wsURL := "ws" + strings.TrimPrefix(server.URL, "http") + "/ws"
	conn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	if err := conn.Write(ctx, websocket.MessageText, client.clientHelloRaw); err != nil {
		t.Fatal(err)
	}
	typ, serverHelloRaw, err := conn.Read(ctx)
	if err != nil || typ != websocket.MessageText {
		t.Fatalf("server hello type=%d err=%v", typ, err)
	}
	good := client.finishHandshake(serverHelloRaw)
	// Corrupting the ciphertext prevents key confirmation. The externally visible
	// result is the generic authentication close, not an oracle about the device.
	good[len(good)-1] ^= 1
	if err := conn.Write(ctx, websocket.MessageBinary, good); err != nil {
		t.Fatal(err)
	}
	typ, _, readErr := conn.Read(ctx)
	if readErr == nil && typ == websocket.MessageBinary {
		t.Fatal("corrupt client-auth accepted")
	}
}
