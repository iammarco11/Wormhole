package portmapping

import (
	"context"
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"
	"time"
)

func TestPCPUsesOwnedNonceAndAssignedPort(t *testing.T) {
	nonce := [12]byte{1, 2, 3}
	reply := make([]byte, 60)
	reply[0], reply[1], reply[36] = 2, 0x81, 17
	binary.BigEndian.PutUint32(reply[4:8], 240)
	copy(reply[24:36], nonce[:])
	binary.BigEndian.PutUint16(reply[40:42], 51820)
	binary.BigEndian.PutUint16(reply[42:44], 43123)
	ip := netip.MustParseAddr("198.20.2.3").As16()
	copy(reply[44:60], ip[:])
	endpoint, lifetime, err := parsePCP(reply, nonce, 51820, 300)
	if err != nil || endpoint.String() != "198.20.2.3:43123" || lifetime != 240*time.Second {
		t.Fatalf("PCP lease = %v, %v, %v", endpoint, lifetime, err)
	}
	if _, _, err := parsePCP(reply, [12]byte{4}, 51820, 300); err == nil {
		t.Fatal("accepted a response for another mapping")
	}
	if _, _, err := parsePCP(reply, nonce, 51820, 0); err == nil {
		t.Fatal("accepted a removal with a live lifetime")
	}
	binary.BigEndian.PutUint32(reply[4:8], 0)
	if _, _, err := parsePCP(reply, nonce, 51820, 0); err != nil {
		t.Fatal(err)
	}
}

func TestUPnPURLStaysAtDefaultRouter(t *testing.T) {
	router := netip.MustParseAddr("192.168.1.1")
	for _, endpoint := range []string{
		"http://127.0.0.1:1900/root.xml",
		"http://192.168.1.1@127.0.0.1/root.xml",
		"http://192.168.1.1:65536/root.xml",
		"https://192.168.1.1/root.xml",
	} {
		if _, err := routerURL(endpoint, router); err == nil {
			t.Errorf("accepted UPnP URL %q", endpoint)
		}
	}
	if _, err := routerURL("http://192.168.1.1:1900/root.xml", router); err != nil {
		t.Fatal(err)
	}
}

func TestUPnPReadsMappingIdentityAndLease(t *testing.T) {
	const service = "urn:schemas-upnp-org:service:WANIPConnection:1"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("SOAPAction") != `"`+service+`#GetSpecificPortMappingEntry"` {
			t.Error("unexpected SOAP action")
		}
		_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>
<u:GetSpecificPortMappingEntryResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">
<NewInternalPort>51820</NewInternalPort><NewInternalClient>192.168.1.2</NewInternalClient>
<NewPortMappingDescription>Wormhole-test</NewPortMappingDescription><NewLeaseDuration>250</NewLeaseDuration>
</u:GetSpecificPortMappingEntryResponse></s:Body></s:Envelope>`)
	}))
	defer server.Close()
	control, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := soap(context.Background(), server.Client(), control, service, "GetSpecificPortMappingEntry", "")
	if err != nil || reply.InternalPort != 51820 || reply.InternalClient != "192.168.1.2" ||
		reply.Description != "Wormhole-test" || reply.Lifetime != 250 {
		t.Fatalf("UPnP mapping = %+v, %v", reply, err)
	}
}
