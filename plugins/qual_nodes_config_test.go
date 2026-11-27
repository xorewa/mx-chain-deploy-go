package plugins

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/sharding"
)

type qualNodesCapture struct {
	raw []byte
	err error
}

func (h *qualNodesCapture) WriteObjectInFile(value interface{}) error {
	var err error
	h.raw, err = json.Marshal(value)
	if err != nil {
		return err
	}
	return h.err
}
func (h *qualNodesCapture) SaveSkToPemFile(string, []byte) error { panic("key writing outside scope") }
func (h *qualNodesCapture) Close()                               {}
func (h *qualNodesCapture) IsInterfaceNil() bool                 { return h == nil }

// TestQualNodesConfig checks the actual generator-to-node JSON boundary, without keys or a node launch.
func TestQualNodesConfig(t *testing.T) {
	publicNodes := []*sharding.InitialNode{{PubKey: "public-validator-fixture", Address: "public-address-fixture", InitialRating: 42 /* experimental (XV-SP2-12-003) */}}
	h := &qualNodesCapture{}
	oh := &outputHandler{nodesSetupHandler: h, roundDuration: 6000 /* experimental (XV-SP2-12-001) */, hysteresisValue: 0.2 /* experimental (XV-SP2-12-002) */, adaptivityValue: true}
	if err := oh.writeNodesSetup(publicNodes); err != nil {
		t.Fatal(err)
	}
	var loaded config.NodesConfig
	if err := json.Unmarshal(h.raw, &loaded); err != nil {
		t.Fatal(err)
	}
	want := config.NodesConfig{StartTime: 0, InitialNodes: []*config.InitialNodeConfig{{PubKey: "public-validator-fixture", Address: "public-address-fixture", InitialRating: 42}}}
	if !reflect.DeepEqual(loaded, want) {
		t.Fatalf("loaded nodes config differs: %+v", loaded)
	}
	var dto map[string]json.RawMessage
	if err := json.Unmarshal(h.raw, &dto); err != nil {
		t.Fatal(err)
	}
	for key, wantJSON := range map[string]string{"startTime": "0", "roundDuration": "6000", "hysteresis": "0.2", "adaptivity": "true"} {
		if string(dto[key]) != wantJSON {
			t.Fatalf("%s: %s, want %s", key, dto[key], wantJSON)
		}
	}
	if len(dto) != 5 {
		t.Fatalf("unexpected DTO keys: %v", dto)
	}
	sentinel := errors.New("write error fixture")
	h.err = sentinel
	if err := oh.writeNodesSetup(publicNodes); !errors.Is(err, sentinel) {
		t.Fatalf("write error not propagated: %v", err)
	}
}
