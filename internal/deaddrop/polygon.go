package deaddrop

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/n4uu/prowl/internal/source"
)

// The resolver contracts behind the October 2026 fake-interview loaders
// are a minimal key-value store: set(bytes32,string) writes a URL under a
// key and emits UrlSet(bytes32 indexed key, string url); get(bytes32)
// returns it. The loaders call get() with a 31-character hex key.
const (
	topicUrlSet       = "0xe5b8d19abad406d94b3e8658eff0e449791fa10065804843bb1af1e3d86d75f6"
	topicOwnerChanged = "0x8be0079c531659141344cd1fd0a4f28419497f9722a3daafe3b4186f6b6457e0"
	selectorGet       = "0x8eaa6ac0"
	// Public Polygon gateways cap eth_getLogs at 10,000 blocks per call.
	logWindow = 10000
)

// Resolver is a contract the loaders read their C2 from.
type Resolver struct {
	Address   string `yaml:"address"`
	Label     string `yaml:"label"`
	FromBlock uint64 `yaml:"from_block"`
}

// PolygonWallet is an operator wallet whose nonce says whether it has sent
// anything (a new deployment, a new funding round) since the last check.
type PolygonWallet struct {
	Address    string `yaml:"address"`
	Label      string `yaml:"label"`
	KnownNonce uint64 `yaml:"known_nonce"`
}

// URLSet is one write to a resolver.
type URLSet struct {
	Time  time.Time `json:"time"`
	Block uint64    `json:"block"`
	Key   string    `json:"key"`
	URL   string    `json:"url"`
	Tx    string    `json:"tx"`
}

// KeyState is the value a key resolves to and when it was written.
type KeyState struct {
	Key     string    `json:"key"`
	URL     string    `json:"url"`
	Since   time.Time `json:"since"`
	Changes int       `json:"changes"`
	// Live is what get() returns at report time; it should equal URL.
	Live string `json:"live"`
}

// ResolverReport is one resolver contract.
type ResolverReport struct {
	Address string     `json:"address"`
	Label   string     `json:"label"`
	Owner   string     `json:"owner,omitempty"`
	Created time.Time  `json:"created,omitempty"`
	Sets    []URLSet   `json:"sets"`
	Keys    []KeyState `json:"keys"`
	// Hosts lists every host:port the contract has ever pointed to, oldest
	// first.
	Hosts      []string  `json:"hosts"`
	LastUpdate time.Time `json:"last_update,omitempty"`
	Error      string    `json:"error,omitempty"`
}

// PolygonWalletReport is one watched operator wallet.
type PolygonWalletReport struct {
	Address    string `json:"address"`
	Label      string `json:"label"`
	Nonce      uint64 `json:"nonce"`
	KnownNonce uint64 `json:"known_nonce"`
	New        int64  `json:"new"`
	Error      string `json:"error,omitempty"`
}

type polyLog struct {
	Address        string   `json:"address"`
	Topics         []string `json:"topics"`
	Data           string   `json:"data"`
	BlockNumber    string   `json:"blockNumber"`
	BlockTimestamp string   `json:"blockTimestamp"`
	TxHash         string   `json:"transactionHash"`
	LogIndex       string   `json:"logIndex"`
}

func (w *Watcher) polyRPC(ctx context.Context, e Endpoints, method string, params ...any) (json.RawMessage, error) {
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	raw, _, err := w.C.Do(ctx, source.Request{Method: http.MethodPost, URL: e.PolygonRPC, Body: body,
		Header: http.Header{"Content-Type": {"application/json"}}})
	if err != nil {
		return nil, err
	}
	var resp struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("polygon rpc: %w", err)
	}
	if resp.Error != nil {
		return nil, fmt.Errorf("polygon rpc: %s", resp.Error.Message)
	}
	return resp.Result, nil
}

// resolverLogs pulls every UrlSet and OwnershipTransferred event the
// resolvers emitted, one 10,000-block window at a time.
func (w *Watcher) resolverLogs(ctx context.Context, e Endpoints, rs []Resolver) ([]polyLog, uint64, error) {
	raw, err := w.polyRPC(ctx, e, "eth_blockNumber")
	if err != nil {
		return nil, 0, err
	}
	var hs string
	_ = json.Unmarshal(raw, &hs)
	head := hexUint(hs)
	if head == 0 {
		return nil, 0, fmt.Errorf("polygon rpc: bad block number %s", raw)
	}
	from := head
	addrs := make([]string, 0, len(rs))
	for _, r := range rs {
		addrs = append(addrs, strings.ToLower(r.Address))
		if r.FromBlock < from {
			from = r.FromBlock
		}
	}
	type window struct{ lo, hi uint64 }
	var windows []window
	for lo := from; lo <= head; lo += logWindow {
		hi := lo + logWindow - 1
		if hi > head {
			hi = head
		}
		windows = append(windows, window{lo, hi})
	}
	var (
		mu      sync.Mutex
		logs    []polyLog
		firstEr error
		wg      sync.WaitGroup
		next    = make(chan window)
	)
	workers := w.PolygonWorkers
	if workers <= 0 {
		workers = 4
	}
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for win := range next {
				filter := map[string]any{
					"address":   addrs,
					"topics":    []any{[]string{topicUrlSet, topicOwnerChanged}},
					"fromBlock": fmt.Sprintf("0x%x", win.lo),
					"toBlock":   fmt.Sprintf("0x%x", win.hi),
				}
				raw, err := w.polyRPC(ctx, e, "eth_getLogs", filter)
				var got []polyLog
				if err == nil {
					err = json.Unmarshal(raw, &got)
				}
				mu.Lock()
				if err != nil && firstEr == nil {
					firstEr = fmt.Errorf("logs %d-%d: %w", win.lo, win.hi, err)
				}
				logs = append(logs, got...)
				mu.Unlock()
			}
		}()
	}
	for _, win := range windows {
		next <- win
	}
	close(next)
	wg.Wait()
	sort.Slice(logs, func(i, j int) bool {
		bi, bj := hexUint(logs[i].BlockNumber), hexUint(logs[j].BlockNumber)
		if bi != bj {
			return bi < bj
		}
		return hexUint(logs[i].LogIndex) < hexUint(logs[j].LogIndex)
	})
	return logs, head, firstEr
}

// DecodeABIString reads a single ABI-encoded string (offset, length, bytes),
// the shape of both the UrlSet data and a get() return value.
func DecodeABIString(h string) (string, error) {
	b, err := hex.DecodeString(strings.TrimPrefix(h, "0x"))
	if err != nil {
		return "", err
	}
	if len(b) < 64 {
		return "", fmt.Errorf("abi string: %d bytes", len(b))
	}
	off := beUint(b[24:32])
	if off+32 > uint64(len(b)) {
		return "", fmt.Errorf("abi string: offset %d out of range", off)
	}
	n := beUint(b[off+24 : off+32])
	if off+32+n > uint64(len(b)) {
		return "", fmt.Errorf("abi string: length %d out of range", n)
	}
	return string(b[off+32 : off+32+n]), nil
}

func beUint(b []byte) uint64 {
	var n uint64
	for _, c := range b {
		n = n<<8 | uint64(c)
	}
	return n
}

// DecodeKey turns an indexed bytes32 topic back into the key. Keys are
// stored as ASCII, NUL-padded to 32 bytes, not hashed.
func DecodeKey(topic string) string {
	b, err := hex.DecodeString(strings.TrimPrefix(topic, "0x"))
	if err != nil {
		return ""
	}
	return strings.TrimRight(string(b), "\x00")
}

// EncodeKey is the inverse, as calldata for get(bytes32).
func EncodeKey(key string) string {
	b := make([]byte, 32)
	copy(b, key)
	return hex.EncodeToString(b)
}

func hostOf(u string) string {
	p, err := url.Parse(u)
	if err != nil || p.Host == "" {
		return u
	}
	return p.Host
}

func (w *Watcher) resolvers(ctx context.Context, e Endpoints, rs []Resolver) []ResolverReport {
	reps := make([]ResolverReport, len(rs))
	idx := map[string]int{}
	for i, r := range rs {
		reps[i] = ResolverReport{Address: strings.ToLower(r.Address), Label: r.Label, Sets: []URLSet{}, Keys: []KeyState{}, Hosts: []string{}}
		idx[reps[i].Address] = i
	}
	logs, _, err := w.resolverLogs(ctx, e, rs)
	if err != nil {
		for i := range reps {
			reps[i].Error = err.Error()
		}
	}
	for _, l := range logs {
		i, ok := idx[strings.ToLower(l.Address)]
		if !ok || len(l.Topics) == 0 {
			continue
		}
		rep := &reps[i]
		ts := time.Unix(int64(hexUint(l.BlockTimestamp)), 0).UTC()
		switch l.Topics[0] {
		case topicOwnerChanged:
			if len(l.Topics) == 3 {
				rep.Owner = "0x" + l.Topics[2][len(l.Topics[2])-40:]
				if rep.Created.IsZero() && strings.Trim(strings.TrimPrefix(l.Topics[1], "0x"), "0") == "" {
					rep.Created = ts
				}
			}
		case topicUrlSet:
			if len(l.Topics) < 2 {
				continue
			}
			u, err := DecodeABIString(l.Data)
			if err != nil {
				continue
			}
			rep.Sets = append(rep.Sets, URLSet{Time: ts, Block: hexUint(l.BlockNumber), Key: DecodeKey(l.Topics[1]), URL: u, Tx: l.TxHash})
		}
	}
	for i := range reps {
		rep := &reps[i]
		state := map[string]*KeyState{}
		var order []string
		seenHost := map[string]bool{}
		for _, s := range rep.Sets {
			k := state[s.Key]
			if k == nil {
				k = &KeyState{Key: s.Key}
				state[s.Key] = k
				order = append(order, s.Key)
			}
			if k.URL != s.URL {
				if k.URL != "" {
					k.Changes++
				}
				k.URL, k.Since = s.URL, s.Time
			}
			if h := hostOf(s.URL); !seenHost[h] {
				seenHost[h] = true
				rep.Hosts = append(rep.Hosts, h)
			}
			rep.LastUpdate = s.Time
		}
		for _, key := range order {
			k := state[key]
			if raw, err := w.polyRPC(ctx, e, "eth_call", map[string]string{"to": rep.Address, "data": selectorGet + EncodeKey(key)}, "latest"); err == nil {
				var h string
				if json.Unmarshal(raw, &h) == nil {
					k.Live, _ = DecodeABIString(h)
				}
			}
			rep.Keys = append(rep.Keys, *k)
		}
	}
	return reps
}

func (w *Watcher) polygonWallet(ctx context.Context, e Endpoints, x PolygonWallet) PolygonWalletReport {
	rep := PolygonWalletReport{Address: strings.ToLower(x.Address), Label: x.Label, KnownNonce: x.KnownNonce}
	raw, err := w.polyRPC(ctx, e, "eth_getTransactionCount", rep.Address, "latest")
	if err != nil {
		rep.Error = err.Error()
		return rep
	}
	var h string
	_ = json.Unmarshal(raw, &h)
	rep.Nonce = hexUint(h)
	rep.New = int64(rep.Nonce) - int64(x.KnownNonce)
	return rep
}
