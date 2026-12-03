package backend

// Backend "captured": spawns distancedesktop/captured as a child process.
// captured captures and encodes in one process. Control is JSON-RPC 2.0 on
// its stdin/stdout, and encoded access units come back as records on fd 3
// (see captured's README for the record layout).

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"sync"
	"time"
)

func init() { Register(&CapturedBackend{}) }

// CapturedBackend runs captured as a child per stream.
type CapturedBackend struct {
	// Bin is the captured binary. Empty uses $CAPTURED_BIN, then "captured"
	// from PATH.
	Bin string
	// Props are extra properties for start, e.g. "pipeline" or
	// "video.encoder". Values are JSON.
	Props map[string]json.RawMessage
}

func (b *CapturedBackend) Name() string { return "captured" }

func (b *CapturedBackend) bin() string {
	if b.Bin != "" {
		return b.Bin
	}
	if v := os.Getenv("CAPTURED_BIN"); v != "" {
		return v
	}
	return "captured"
}

// child is one running captured process.
type child struct {
	cmd       *exec.Cmd
	stdin     io.WriteCloser
	media     *os.File
	mu        sync.Mutex
	id        int
	wait      map[int]chan rpcReply
	closed    bool
	stopped   chan string // stopped notifications
	closeOnce sync.Once
}

type rpcReply struct {
	Result json.RawMessage
	Err    error
}

func (b *CapturedBackend) spawn(withMedia bool) (*child, error) {
	cmd := exec.Command(b.bin())
	cmd.Stderr = os.Stderr
	c := &child{cmd: cmd, wait: map[int]chan rpcReply{}, stopped: make(chan string, 1)}
	var mw *os.File
	if withMedia {
		mr, w, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		c.media, mw = mr, w
		passMedia(cmd, mw)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	c.stdin = stdin
	if err := cmd.Start(); err != nil {
		if c.media != nil {
			c.media.Close()
			mw.Close()
		}
		return nil, fmt.Errorf("captured: %w", err)
	}
	if mw != nil {
		mw.Close()
	}
	go c.read(stdout)
	return c, nil
}

func (c *child) read(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		var m struct {
			ID     *int            `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
			Result json.RawMessage `json:"result"`
			Error  *struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(sc.Bytes(), &m) != nil {
			continue
		}
		if m.ID == nil {
			if m.Method == "stopped" {
				var p struct {
					Error string `json:"error"`
				}
				json.Unmarshal(m.Params, &p)
				select {
				case c.stopped <- p.Error:
				default:
				}
			}
			continue
		}
		c.mu.Lock()
		ch := c.wait[*m.ID]
		delete(c.wait, *m.ID)
		c.mu.Unlock()
		if ch == nil {
			continue
		}
		rep := rpcReply{Result: m.Result}
		if m.Error != nil {
			rep.Err = errors.New(m.Error.Message)
		}
		ch <- rep
	}
	c.mu.Lock()
	c.closed = true
	for id, ch := range c.wait {
		ch <- rpcReply{Err: errors.New("captured exited")}
		delete(c.wait, id)
	}
	c.mu.Unlock()
	close(c.stopped)
}

func (c *child) call(ctx context.Context, method string, params, out any) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return errors.New("captured exited")
	}
	c.id++
	id := c.id
	ch := make(chan rpcReply, 1)
	c.wait[id] = ch
	c.mu.Unlock()
	msg, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	if _, err := c.stdin.Write(append(msg, '\n')); err != nil {
		return err
	}
	select {
	case rep := <-ch:
		if rep.Err != nil {
			return fmt.Errorf("captured %s: %w", method, rep.Err)
		}
		if out != nil {
			return json.Unmarshal(rep.Result, out)
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// close ends the child: closing stdin makes captured exit; kill if it doesn't.
func (c *child) close() {
	c.closeOnce.Do(func() {
		c.stdin.Close()
		done := make(chan struct{})
		go func() { c.cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			c.cmd.Process.Kill()
			<-done
		}
		if c.media != nil {
			c.media.Close()
		}
	})
}

// ListDisplays returns the displays of the configured pipeline, or with
// pipeline=auto of the first one that works here, which is the one captured
// picks.
func (b *CapturedBackend) ListDisplays(ctx context.Context) ([]Display, error) {
	c, err := b.spawn(false)
	if err != nil {
		return nil, err
	}
	defer c.close()
	var res struct {
		Pipelines []struct {
			Name     string    `json:"name"`
			Error    string    `json:"error"`
			Displays []Display `json:"displays"`
		} `json:"pipelines"`
	}
	if err := c.call(ctx, "list", nil, &res); err != nil {
		return nil, err
	}
	want := b.pipeline()
	var errs []error
	for _, p := range res.Pipelines {
		if want != "auto" && p.Name != want {
			continue
		}
		if p.Error != "" {
			if want != "auto" {
				return nil, fmt.Errorf("captured: %s: %s", p.Name, p.Error)
			}
			errs = append(errs, fmt.Errorf("%s: %s", p.Name, p.Error))
			continue
		}
		log.Printf("captured: pipeline %s, %d display(s)", p.Name, len(p.Displays))
		return p.Displays, nil
	}
	if want != "auto" {
		return nil, fmt.Errorf("captured: no pipeline named %q", want)
	}
	return nil, fmt.Errorf("captured: no pipeline works here: %w", errors.Join(errs...))
}

// pipeline is the configured "pipeline" property, or "auto".
func (b *CapturedBackend) pipeline() string {
	var name string
	if raw, ok := b.Props["pipeline"]; ok && json.Unmarshal(raw, &name) == nil && name != "" {
		return name
	}
	return "auto"
}

// capturedStream is one logical captured stream. The child process is
// respawned when it dies (e.g. the X server it captures went away and came
// back); the stream only ends on Close or when restarts keep failing before
// a single frame arrives.
type capturedStream struct {
	b      *CapturedBackend
	req    StartRequest
	params map[string]any
	width  int
	height int
	codec  string
	chunks chan H264Chunk
	done   chan struct{}
	once   sync.Once

	mu sync.Mutex
	c  *child // current child, swapped on restart
}

func (s *capturedStream) Chunks() <-chan H264Chunk { return s.chunks }
func (s *capturedStream) Width() int               { return s.width }
func (s *capturedStream) Height() int              { return s.height }
func (s *capturedStream) FPS() int                 { return s.req.FPS }
func (s *capturedStream) Codec() string            { return s.codec }

func (s *capturedStream) Close() error {
	s.once.Do(func() {
		close(s.done)
		if c := s.current(); c != nil {
			c.close()
		}
	})
	return nil
}

func (s *capturedStream) current() *child {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.c
}

func (s *capturedStream) swap(c *child) {
	s.mu.Lock()
	s.c = c
	s.mu.Unlock()
}

// RequestKeyframe asks for an IDR on the next frame, for late joiners.
func (s *capturedStream) RequestKeyframe() {
	c := s.current()
	if c == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := c.call(ctx, "set", map[string]any{"video.keyframe": true}, nil); err != nil {
		log.Printf("captured: keyframe: %v", err)
	}
}

// SetBitrate changes the target bitrate while streaming.
func (s *capturedStream) SetBitrate(bps int) error {
	c := s.current()
	if c == nil {
		return errors.New("captured not running")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return c.call(ctx, "set", map[string]any{"video.bitrate": bps}, nil)
}

// spawnStart spawns captured and starts capture+encode on it.
func (b *CapturedBackend) spawnStart(ctx context.Context, req StartRequest, params map[string]any) (*child, [2]int, error) {
	var size [2]int
	c, err := b.spawn(true)
	if err != nil {
		return nil, size, err
	}
	var res struct {
		Pipeline string `json:"video.active_pipeline"`
		Encoder  string `json:"video.active_encoder"`
		HW       string `json:"video.hw"`
		Size     [2]int `json:"video.size"`
	}
	if err := c.call(ctx, "start", params, &res); err != nil {
		c.close()
		return nil, size, err
	}
	log.Printf("captured: %s %dx%d@%d with %s (hw %q)", res.Pipeline, res.Size[0], res.Size[1], req.FPS, res.Encoder, res.HW)
	return c, res.Size, nil
}

// StartStream spawns captured, starts capture+encode and forwards its access
// units.
func (b *CapturedBackend) StartStream(ctx context.Context, req StartRequest) (Stream, error) {
	if req.FPS <= 0 {
		req.FPS = 60
	}
	if req.Codec == "" {
		req.Codec = "h264"
	}
	params := map[string]any{
		"display":     req.DisplayID,
		"video.fps":   req.FPS,
		"video.codec": req.Codec,
	}
	if req.Bitrate > 0 {
		params["video.bitrate"] = req.Bitrate
	}
	for k, v := range b.Props {
		if k == "video.codec" {
			log.Printf("captured: ignoring video.codec=%s, the codec comes from the client's start (%s)", v, req.Codec)
			continue
		}
		params[k] = v
	}
	c, size, err := b.spawnStart(ctx, req, params)
	if err != nil {
		return nil, err
	}
	s := &capturedStream{
		b:      b,
		req:    req,
		params: params,
		width:  size[0],
		height: size[1],
		codec:  req.Codec,
		chunks: make(chan H264Chunk, 128),
		done:   make(chan struct{}),
	}
	s.c = c
	go s.run(c)
	return s, nil
}

// run forwards access units from the child, respawning it when it dies for
// as long as the stream is open. The chunks channel closes only on Close.
func (s *capturedStream) run(first *child) {
	defer close(s.chunks)
	c := first
	for {
		death := make(chan string, 1)
		pumpDone := make(chan struct{})
		go s.pump(c, death, pumpDone)
		go func(c *child) {
			if msg, ok := <-c.stopped; ok && msg != "" {
				select {
				case death <- "stopped: " + msg:
				default:
				}
			}
		}(c)
		var why string
		select {
		case <-s.done:
			// pump is the only chunks sender; wait for it before the
			// deferred close(chunks), or a frame in flight panics.
			<-pumpDone
			return
		case why = <-death:
		}
		select {
		case <-s.done:
			<-pumpDone
			return
		default:
		}
		log.Printf("captured: child lost (%s); restarting capture", why)
		c.close()
		<-pumpDone
		// captured only sends IDRs on request, so decoders can only resync at
		// the next requested keyframe: tell consumers, then ask the new child.
		select {
		case s.chunks <- H264Chunk{Restart: true}:
		case <-s.done:
			return
		}
		nc, err := s.respawn()
		if nc == nil {
			return // Closed while respawning
		}
		c = nc
		s.swap(c)
		if err == nil {
			log.Printf("captured: capture restarted")
		}
		s.RequestKeyframe()
	}
}

// respawn tries to start a fresh child until it succeeds or the stream is
// closed, backing off to at most 2 s between attempts.
func (s *capturedStream) respawn() (*child, error) {
	backoff := 300 * time.Millisecond
	var err error
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		var nc *child
		nc, _, err = s.b.spawnStart(ctx, s.req, s.params)
		cancel()
		if err == nil {
			return nc, nil
		}
		select {
		case <-s.done:
			return nil, err
		case <-time.After(backoff):
		}
		log.Printf("captured: restart failed (%v); retrying", err)
		if backoff < 2*time.Second {
			backoff *= 2
			if backoff > 2*time.Second {
				backoff = 2 * time.Second
			}
		}
	}
}

const (
	recVideo  = 0
	recFormat = 2
	flagKey   = 1
	maxRecord = 64 << 20
)

// pump turns one child's media records into chunks until the child goes
// away, then reports the death.
func (s *capturedStream) pump(c *child, death chan<- string, pumpDone chan<- struct{}) {
	defer close(pumpDone)
	gone := func(msg string) {
		select {
		case death <- msg:
		default:
		}
	}
	r := bufio.NewReaderSize(c.media, 1<<20)
	var hdr [16]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			gone(fmt.Sprintf("media: %v", err))
			return
		}
		n := binary.BigEndian.Uint32(hdr[0:])
		if n > maxRecord {
			gone(fmt.Sprintf("record of %d bytes", n))
			return
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(r, buf); err != nil {
			gone(fmt.Sprintf("media: %v", err))
			return
		}
		switch hdr[4] {
		case recFormat:
			log.Printf("captured: format %s", buf)
		case recVideo:
			select {
			case s.chunks <- H264Chunk{Data: buf, Keyframe: hdr[5]&flagKey != 0, AccessUnit: true}:
			case <-s.done:
				return
			}
		}
	}
}
