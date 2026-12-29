//go:build cgo

package routing

/*
#cgo LDFLAGS: -framework CoreFoundation -framework SystemConfiguration
#include <CoreFoundation/CoreFoundation.h>
#include <SystemConfiguration/SystemConfiguration.h>

static SCDynamicStoreRef wormhole_dns(void) {
	SCDynamicStoreRef store = SCDynamicStoreCreate(NULL, CFSTR("Wormhole tunnel DNS"), NULL, NULL);
	if (!store) return NULL;
	CFMutableDictionaryRef dns = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	const void *addresses[] = {CFSTR("9.9.9.9"), CFSTR("149.112.112.112")};
	const void *domains[] = {CFSTR("")};
	int order = 1;
	CFNumberRef priority = CFNumberCreate(NULL, kCFNumberIntType, &order);
	const void *orders[] = {priority};
	CFArrayRef nameservers = CFArrayCreate(NULL, addresses, 2, &kCFTypeArrayCallBacks);
	CFArrayRef match = CFArrayCreate(NULL, domains, 1, &kCFTypeArrayCallBacks);
	CFArrayRef priorities = CFArrayCreate(NULL, orders, 1, &kCFTypeArrayCallBacks);
	CFDictionarySetValue(dns, kSCPropNetDNSServerAddresses, nameservers);
	CFDictionarySetValue(dns, kSCPropNetDNSSupplementalMatchDomains, match);
	CFDictionarySetValue(dns, kSCPropNetDNSSupplementalMatchOrders, priorities);
	CFDictionarySetValue(dns, kSCPropNetDNSSearchOrder, priority);
	Boolean installed = SCDynamicStoreAddTemporaryValue(store, CFSTR("State:/Network/Service/com.wormhole.full-tunnel/DNS"), dns);
	CFRelease(priorities);
	CFRelease(match);
	CFRelease(nameservers);
	CFRelease(priority);
	CFRelease(dns);
	if (!installed) {
		CFRelease(store);
		return NULL;
	}
	return store;
}
static void wormhole_release_dns(SCDynamicStoreRef store) {
	CFRelease(store);
}
*/
import "C"

import "errors"

func installDNS() (func(), error) {
	store := C.wormhole_dns()
	if store == 0 {
		return nil, errors.New("could not set temporary macOS tunnel DNS")
	}
	return func() { C.wormhole_release_dns(store) }, nil
}
