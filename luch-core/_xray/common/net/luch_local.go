// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Luch addition to Xray-core common/net (new file, no upstream file changed).

package net

// ResetLocalIPCache drops the list of this computer's addresses that IsLocal keeps for a
// minute. Process rules ("process" in routing, Luch's per-app rules) ask IsLocal whether a
// connection comes from this computer; a list read before the TUN adapter got its address
// says no for the TUN address for up to a minute, and per-app rules then do not match.
// luch-core calls it once the instance (and so the TUN) is up and after every change.
func ResetLocalIPCache() {
	localIPCache.Store(nil)
}
