package main

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/okdaichi/webtransport-go"

	"distancedesktop/agent/src/backend"
	"distancedesktop/agent/src/input"
)

// stringList collects a repeatable string flag (e.g. --allow-origin).
type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

// subscriber wraps one WebTransport session's control + video streams.
type subscriber struct {
	sess     *webtransport.Session
	deviceID string
	ctrl     *webtransport.Stream
	ctrlMu   sync.Mutex
	video    *webtransport.SendStream
	// needKey holds back frames from a late joiner until the next keyframe.
	// Guarded by streamState.subMu.
	needKey        bool
	lastInputError string
}

// streamState tracks the one active video stream.
type streamState struct {
	stream backend.Stream

	subscribers map[*subscriber]struct{}
	subMu       sync.Mutex
	stopPub     context.CancelFunc
	streamStart time.Time

	owner          *subscriber
	geometry       input.Geometry
	input          *input.Controller
	inputTried     bool
	inputErr       error
	inputTryAt     time.Time
	inputReconnect bool
	inputCh        chan input.Event
	inputCtx       context.Context
	inputStop      context.CancelFunc
}

var (
	state   *streamState
	stateMu sync.Mutex

	// activeBackend is resolved at startup from --backend/--<backend> flags.
	activeBackend backend.Backend
)

// listDisplays queries the active backend (kept as a helper for session.go).
func listDisplays() ([]backend.Display, error) {
	if activeBackend == nil {
		b, err := backend.Get("captured")
		if err != nil {
			return nil, err
		}
		activeBackend = b
	}
	return activeBackend.ListDisplays(context.Background())
}
