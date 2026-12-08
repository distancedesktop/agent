package main

import (
	"strings"
	"testing"
)

func TestDirectEndpointsUseSpecificListenerAddress(t *testing.T) {
	endpoints := directEndpointAdvertisements("192.0.2.10:52020", 52020, "192.0.2.10:52021", "192.0.2.10:52022", func() []byte { return nil }, nil, false, nil)
	if len(endpoints) != 3 {
		t.Fatalf("endpoint count=%d want 3: %#v", len(endpoints), endpoints)
	}
	for _, endpoint := range endpoints {
		url := endpoint["url"].(string)
		if !strings.Contains(url, "192.0.2.10") {
			t.Errorf("endpoint expanded beyond bound listener: %s", url)
		}
	}
}

func TestDirectEndpointWildcardUsesDiscoveredLANAddresses(t *testing.T) {
	hosts := endpointAdvertiseHosts(":52021", []string{"192.0.2.10", "192.0.2.11"})
	if len(hosts) != 2 || hosts[0] != "192.0.2.10" || hosts[1] != "192.0.2.11" {
		t.Fatalf("wildcard hosts=%v", hosts)
	}
	hosts = endpointAdvertiseHosts("192.0.2.10:52021", []string{"192.0.2.11"})
	if len(hosts) != 1 || hosts[0] != "192.0.2.10" {
		t.Fatalf("specific hosts=%v", hosts)
	}
}
