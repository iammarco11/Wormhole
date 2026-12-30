//go:build cgo

package macos

/*
#cgo CFLAGS: -x objective-c
#cgo LDFLAGS: -framework Foundation -framework ServiceManagement
#include <dispatch/dispatch.h>
#include <stdlib.h>
#include <string.h>
#import <Foundation/Foundation.h>
#import <ServiceManagement/SMAppService.h>

static const char *vpn_setup(int enable, char **failure) {
	@autoreleasepool {
		NSURL *appURL = NSBundle.mainBundle.bundleURL.URLByResolvingSymlinksInPath;
		if (![appURL.URLByDeletingLastPathComponent.path isEqualToString:@"/Applications"]) {
			return "install";
		}

		SMAppService *service = [SMAppService daemonServiceWithPlistName:@"com.iammarco11.wormhole.tunnel.plist"];
		if (enable && service.status == SMAppServiceStatusNotRegistered) {
			NSError *err = nil;
			if (![service registerAndReturnError:&err] && service.status != SMAppServiceStatusRequiresApproval) {
				const char *message = err.localizedDescription.UTF8String;
				*failure = strdup(message ? message : "macOS could not register the VPN helper.");
			}
		}

		switch (service.status) {
		case SMAppServiceStatusEnabled:
			return "enabled";
		case SMAppServiceStatusNotRegistered:
			return "disabled";
		case SMAppServiceStatusRequiresApproval:
			if (enable) {
				dispatch_async(dispatch_get_main_queue(), ^{
					[SMAppService openSystemSettingsLoginItems];
				});
			}
			return "approval";
		default:
			return "missing";
		}
	}
}
*/
import "C"

import (
	"errors"
	"unsafe"
)

// VPNSetup reads the service state and optionally requests registration or opens approval settings.
func VPNSetup(enable bool) (string, error) {
	var failure *C.char
	var request C.int
	if enable {
		request = 1
	}
	status := C.vpn_setup(request, &failure)
	if failure != nil {
		defer C.free(unsafe.Pointer(failure))
		return "", errors.New(C.GoString(failure))
	}
	return C.GoString(status), nil
}
