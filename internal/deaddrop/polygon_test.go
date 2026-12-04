package deaddrop

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/n4uu/prowl/internal/source"
)

// abiString encodes s the way the contract returns it and logs it.
func abiString(s string) string {
	pad := (32 - len(s)%32) % 32
	return "0x" + fmt.Sprintf("%064x%064x", 32, len(s)) + hex.EncodeToString([]byte(s)) + strings.Repeat("00", pad)
}

func TestDecodeABIString(t *testing.T) {
	if got, err := DecodeABIString("0x"); err == nil {
		t.Fatalf("empty input decoded to %q", got)
	}
	// The team3 resolver's value since 28 September 2026.
	got, err := DecodeABIString(abiString("http://80.190.73.17:5000"))
	if err != nil || got != "http://80.190.73.17:5000" {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, err := DecodeABIString("0x" + fmt.Sprintf("%064x%064x", 32, 400)); err == nil {
		t.Fatal("length past the end accepted")
	}
}

func TestKeyRoundTrip(t *testing.T) {
	const key = "61d64ce104c85a222cf9006b3087965"
	topic := "0x3631643634636531303463383561323232636639303036623330383739363500"
	if got := DecodeKey(topic); got != key {
		t.Fatalf("DecodeKey = %q", got)
	}
	if got := "0x" + EncodeKey(key); got != topic {
		t.Fatalf("EncodeKey = %s", got)
	}
	if got := DecodeKey("0x7465616d33" + strings.Repeat("0", 54)); got != "team3" {
		t.Fatalf("DecodeKey = %q", got)
	}
}

func TestDefangURL(t *testing.T) {
	if got := defangURL("http://80.190.73.17:5000"); got != "hxxp://80.190.73[.]17:5000" {
		t.Fatalf("got %s", got)
	}
}

func TestResolvers(t *testing.T) {
	const contract = "0x1a9700e5d74f64429594df53efcb6bc8c3936cb5"
	key := "0x" + EncodeKey("61d64ce104c85a222cf9006b3087965")
	label := "0x" + EncodeKey("team3")
	ev := func(block uint64, ts int64, topics []string, data string) map[string]any {
		return map[string]any{"address": contract, "topics": topics, "data": data, "blockNumber": fmt.Sprintf("0x%x", block),
			"blockTimestamp": fmt.Sprintf("0x%x", ts), "transactionHash": fmt.Sprintf("0x%064x", block), "logIndex": "0x0"}
	}
	logs := []map[string]any{
		ev(93964730, 1789652128, []string{topicOwnerChanged, "0x" + strings.Repeat("0", 64), "0x000000000000000000000000e9b2bb01cbde3b8447c57ad4e81627927c16732a"}, "0x"),
		ev(93964820, 1789652263, []string{topicUrlSet, key}, abiString("http://66.235.168.14:5000")),
		ev(93964826, 1789652272, []string{topicUrlSet, label}, abiString("http://66.235.168.14:5000")),
		ev(94588391, 1790587727, []string{topicUrlSet, key}, abiString("http://80.190.73.17:5000")),
		ev(94588396, 1790587734, []string{topicUrlSet, label}, abiString("http://80.190.73.17:5000")),
	}
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		b, _ := io.ReadAll(r.Body)
		var req struct {
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		_ = json.Unmarshal(b, &req)
		switch req.Method {
		case "eth_blockNumber":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":"0x%x"}`, 94600000)
		case "eth_getLogs":
			var f struct{ FromBlock, ToBlock string }
			_ = json.Unmarshal(req.Params[0], &f)
			if !bytes.Contains(req.Params[0], []byte(topicUrlSet)) || !bytes.Contains(req.Params[0], []byte(contract)) {
				t.Errorf("filter %s", req.Params[0])
			}
			lo, hi := hexUint(f.FromBlock), hexUint(f.ToBlock)
			if hi-lo >= logWindow {
				t.Errorf("window %d-%d too wide", lo, hi)
			}
			var in []map[string]any
			for _, l := range logs {
				if n := hexUint(l["blockNumber"].(string)); n >= lo && n <= hi {
					in = append(in, l)
				}
			}
			json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": in})
		case "eth_call":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":%q}`, abiString("http://80.190.73.17:5000"))
		case "eth_getTransactionCount":
			fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":"0x1e"}`)
		default:
			t.Errorf("unexpected rpc %s", b)
		}
	}))
	defer srv.Close()
	cfg := &Config{
		Name:             "test",
		PolygonResolvers: []Resolver{{Address: "0x1a9700E5D74f64429594dF53EFCb6bc8c3936CB5", Label: "team3", FromBlock: 93964730}},
		PolygonWallets:   []PolygonWallet{{Address: "0x62306bbaac0508d3be1647adeadc74ca43cacb41", KnownNonce: 26}},
	}
	w := &Watcher{C: source.NewClient(nil, false), E: Endpoints{PolygonRPC: srv.URL}, PolygonWorkers: 3}
	r := w.Run(context.Background(), cfg)
	if len(r.Resolvers) != 1 {
		t.Fatalf("resolvers = %+v", r.Resolvers)
	}
	x := r.Resolvers[0]
	if x.Error != "" {
		t.Fatal(x.Error)
	}
	if x.Owner != "0xe9b2bb01cbde3b8447c57ad4e81627927c16732a" || x.Created.Unix() != 1789652128 || len(x.Sets) != 4 {
		t.Fatalf("resolver = %+v", x)
	}
	if len(x.Keys) != 2 || x.Keys[0].Key != "61d64ce104c85a222cf9006b3087965" || x.Keys[1].Key != "team3" {
		t.Fatalf("keys = %+v", x.Keys)
	}
	k := x.Keys[0]
	if k.URL != "http://80.190.73.17:5000" || k.Live != k.URL || k.Changes != 1 || k.Since.Unix() != 1790587727 {
		t.Fatalf("key = %+v", k)
	}
	if strings.Join(x.Hosts, ",") != "66.235.168.14:5000,80.190.73.17:5000" {
		t.Fatalf("hosts = %v", x.Hosts)
	}
	if len(r.PolyWal) != 1 || r.PolyWal[0].Nonce != 30 || r.PolyWal[0].New != 4 {
		t.Fatalf("wallets = %+v", r.PolyWal)
	}
	// 64 windows of 10,000 blocks, plus head, two eth_calls and one nonce.
	if got := calls.Load(); got != 64+1+2+1 {
		t.Fatalf("%d rpc calls", got)
	}
	var out bytes.Buffer
	WriteText(&out, r)
	if !strings.Contains(out.String(), "hxxp://80.190.73[.]17:5000 since 2026-09-28 09:28, 1 change") {
		t.Fatalf("text output:\n%s", out.String())
	}
}

func TestLoadOttercandy(t *testing.T) {
	c, err := Load("ottercandy")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.PolygonResolvers) != 6 || len(c.PolygonWallets) != 3 {
		t.Fatalf("config = %+v", c)
	}
}
