// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Luch addition to Xray-core common/log (new file, no upstream file changed).

package log

// CurrentHandler returns the handler Record writes to (nil if none), so luch-core can put
// its counters in front of it and pass every message on.
func CurrentHandler() Handler {
	if h := logHandler.Load(); h != nil {
		return *h
	}
	return nil
}
