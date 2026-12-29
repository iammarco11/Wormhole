package portmapping

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type upnpDevice struct {
	Services []upnpService `xml:"serviceList>service"`
	Children []upnpDevice  `xml:"deviceList>device"`
}

type upnpService struct {
	Type string `xml:"serviceType"`
	URL  string `xml:"controlURL"`
}

func (device upnpDevice) connection() (upnpService, bool) {
	for _, service := range device.Services {
		switch service.Type {
		case "urn:schemas-upnp-org:service:WANIPConnection:1",
			"urn:schemas-upnp-org:service:WANIPConnection:2",
			"urn:schemas-upnp-org:service:WANPPPConnection:1":
			return service, true
		}
	}
	for _, child := range device.Children {
		if service, ok := child.connection(); ok {
			return service, true
		}
	}
	return upnpService{}, false
}

func openUPnP(ctx context.Context, local, router netip.Addr, port uint16) (*Lease, error) {
	location, err := discoverUPnP(ctx, local, router)
	if err != nil {
		return nil, err
	}
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IP(local.AsSlice())}}
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", addr)
		},
	}
	httpClient := &http.Client{
		Timeout: 2 * time.Second, Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, location.String(), nil)
	if err != nil {
		return nil, err
	}
	reply, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	var description struct {
		Base   string     `xml:"URLBase"`
		Device upnpDevice `xml:"device"`
	}
	err = xml.NewDecoder(io.LimitReader(reply.Body, 256<<10)).Decode(&description)
	reply.Body.Close()
	if err != nil || reply.StatusCode != http.StatusOK {
		return nil, errors.New("could not read the router's UPnP description")
	}
	service, ok := description.Device.connection()
	if !ok {
		return nil, errors.New("the router has no UPnP WAN connection service")
	}
	if description.Base != "" {
		location, err = routerURL(description.Base, router)
		if err != nil {
			return nil, err
		}
	}
	control, err := location.Parse(service.URL)
	if err != nil {
		return nil, err
	}
	if _, err := routerURL(control.String(), router); err != nil {
		return nil, err
	}

	var id [8]byte
	_, _ = rand.Read(id[:])
	label := "Wormhole-" + hex.EncodeToString(id[:])
	update := func(ctx context.Context, external uint16, lifetime uint32) (netip.AddrPort, time.Duration, error) {
		mapping := fmt.Sprintf("<NewRemoteHost></NewRemoteHost><NewExternalPort>%d</NewExternalPort><NewProtocol>UDP</NewProtocol>", external)
		current, err := soap(ctx, httpClient, control, service.Type, "GetSpecificPortMappingEntry", mapping)
		ours := err == nil && current.Description == label && current.InternalClient == local.String() &&
			current.InternalPort == port
		if lifetime == 0 {
			if !ours {
				return netip.AddrPort{}, 0, nil
			}
			_, err := soap(ctx, httpClient, control, service.Type, "DeletePortMapping", mapping)
			return netip.AddrPort{}, 0, err
		}
		if err != nil && current.Fault != "714" {
			return netip.AddrPort{}, 0, err
		}
		if err == nil && !ours {
			return netip.AddrPort{}, 0, errors.New("the router already uses this UDP port")
		}
		addressReply, err := soap(ctx, httpClient, control, service.Type, "GetExternalIPAddress", "")
		if err != nil {
			return netip.AddrPort{}, 0, err
		}
		address, err := netip.ParseAddr(strings.TrimSpace(addressReply.ExternalIP))
		if err != nil || !address.Is4() || address.IsUnspecified() {
			return netip.AddrPort{}, 0, errors.New("the router did not provide a UPnP WAN IPv4 address")
		}
		args := mapping + fmt.Sprintf("<NewInternalPort>%d</NewInternalPort><NewInternalClient>%s</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>%s</NewPortMappingDescription><NewLeaseDuration>%d</NewLeaseDuration>", port, local, label, lifetime)
		if _, err := soap(ctx, httpClient, control, service.Type, "AddPortMapping", args); err != nil {
			return netip.AddrPort{}, 0, err
		}
		confirmed, err := soap(ctx, httpClient, control, service.Type, "GetSpecificPortMappingEntry", mapping)
		if err != nil || confirmed.Description != label || confirmed.InternalClient != local.String() ||
			confirmed.InternalPort != port {
			return netip.AddrPort{}, 0, errors.New("the router did not confirm ownership of the UPnP mapping")
		}
		if confirmed.Lifetime == 0 {
			_, _ = soap(ctx, httpClient, control, service.Type, "DeletePortMapping", mapping)
			return netip.AddrPort{}, 0, errors.New("the router would only grant a permanent UPnP mapping")
		}
		return netip.AddrPortFrom(address, external), time.Duration(confirmed.Lifetime) * time.Second, nil
	}
	endpoint, lifetime, err := update(ctx, port, requestedLifetime)
	if err != nil {
		return nil, err
	}
	return &Lease{Protocol: "UPnP", External: endpoint, Lifetime: lifetime, update: update}, nil
}

func discoverUPnP(ctx context.Context, local, router netip.Addr) (*url.URL, error) {
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IP(local.AsSlice())})
	if err != nil {
		return nil, err
	}
	defer socket.Close()
	ctx, cancel := context.WithTimeout(ctx, 1800*time.Millisecond)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { socket.SetReadDeadline(time.Now()) })
	defer stop()
	request := []byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: upnp:rootdevice\r\n\r\n")
	_, multicastErr := socket.WriteToUDPAddrPort(request, netip.MustParseAddrPort("239.255.255.250:1900"))
	_, unicastErr := socket.WriteToUDPAddrPort(request, netip.AddrPortFrom(router, 1900))
	if multicastErr != nil && unicastErr != nil {
		return nil, errors.Join(multicastErr, unicastErr)
	}
	var buffer [4096]byte
	for {
		size, source, err := socket.ReadFromUDPAddrPort(buffer[:])
		if err != nil {
			return nil, errors.New("the default router did not answer UPnP discovery")
		}
		if source.Addr().Unmap() != router {
			continue
		}
		reader := textproto.NewReader(bufio.NewReader(bytes.NewReader(buffer[:size])))
		status, err := reader.ReadLine()
		if err != nil || !strings.HasPrefix(status, "HTTP/1.1 200") {
			continue
		}
		fields, err := reader.ReadMIMEHeader()
		if err != nil {
			continue
		}
		if location, err := routerURL(fields.Get("Location"), router); err == nil {
			return location, nil
		}
	}
}

func routerURL(value string, router netip.Addr) (*url.URL, error) {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "http" || parsed.User != nil || parsed.Hostname() != router.String() ||
		parsed.Fragment != "" {
		return nil, errors.New("the UPnP URL does not point to the default router")
	}
	if port := parsed.Port(); port != "" {
		value, err := strconv.ParseUint(port, 10, 16)
		if err != nil || value == 0 {
			return nil, errors.New("the UPnP URL has an invalid port")
		}
	}
	return parsed, nil
}

type soapReply struct {
	Fault          string
	ExternalIP     string
	Description    string
	InternalClient string
	InternalPort   uint16
	Lifetime       uint32
}

func soap(ctx context.Context, client *http.Client, control *url.URL, service, action, args string) (soapReply, error) {
	const envelope = `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>%s</s:Body></s:Envelope>`
	body := fmt.Sprintf(envelope, fmt.Sprintf("<u:%s xmlns:u=\"%s\">%s</u:%s>", action, service, args, action))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, control.String(), strings.NewReader(body))
	if err != nil {
		return soapReply{}, err
	}
	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	req.Header.Set("SOAPAction", `"`+service+"#"+action+`"`)
	reply, err := client.Do(req)
	if err != nil {
		return soapReply{}, err
	}
	defer reply.Body.Close()

	var parsed struct {
		Body struct {
			Result struct {
				Fault          string `xml:"detail>UPnPError>errorCode"`
				ExternalIP     string `xml:"NewExternalIPAddress"`
				Description    string `xml:"NewPortMappingDescription"`
				InternalClient string `xml:"NewInternalClient"`
				InternalPort   uint16 `xml:"NewInternalPort"`
				Lifetime       uint32 `xml:"NewLeaseDuration"`
			} `xml:",any"`
		} `xml:"Body"`
	}
	err = xml.NewDecoder(io.LimitReader(reply.Body, 32<<10)).Decode(&parsed)
	if err != nil || reply.StatusCode != http.StatusOK || parsed.Body.Result.Fault != "" {
		return soapReply{Fault: parsed.Body.Result.Fault}, fmt.Errorf("the router rejected UPnP %s", action)
	}
	result := parsed.Body.Result
	return soapReply{ExternalIP: result.ExternalIP, Description: result.Description, InternalClient: result.InternalClient, InternalPort: result.InternalPort, Lifetime: result.Lifetime}, nil
}
