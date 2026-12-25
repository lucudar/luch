// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Luch addition to Xray-core (github.com/xtls/xray-core, app/proxyman/outbound), added to
// the package at build time through `go build -overlay` (see luch-core/README.md). It is a
// new file: no upstream file is changed by it.

package outbound

import (
	"sync"

	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/common/errors"
)

// ReplaceHandlers puts the handlers in place of those with the same tags and removes the
// tags in remove, in one step under the manager lock: a dispatch looking a tag up sees the
// old handler or the new one, never a missing tag (a missing tag would send the flow to
// the default handler). defaultTag, when not empty, names the new default handler. The
// replaced and removed handlers are returned, still open: the caller closes them, which
// aborts the flows they carry.
func (m *Manager) ReplaceHandlers(put []outbound.Handler, remove []string, defaultTag string) ([]outbound.Handler, error) {
	for _, h := range put {
		if h == nil || h.Tag() == "" {
			return nil, errors.New("ReplaceHandlers: handler without a tag")
		}
	}
	m.access.Lock()
	defer m.access.Unlock()
	if defaultTag != "" {
		found := m.taggedHandler[defaultTag] != nil
		for _, h := range put {
			found = found || h.Tag() == defaultTag
		}
		for _, t := range remove {
			if t == defaultTag {
				found = false
			}
		}
		if !found {
			return nil, errors.New("ReplaceHandlers: no handler for the default tag ", defaultTag)
		}
	}
	if m.running {
		for i, h := range put {
			if err := h.Start(); err != nil {
				for _, s := range put[:i] {
					_ = s.Close()
				}
				return nil, err
			}
		}
	}
	var old []outbound.Handler
	for _, h := range put {
		if o := m.taggedHandler[h.Tag()]; o != nil && o != h {
			old = append(old, o)
		}
		m.taggedHandler[h.Tag()] = h
	}
	for _, tag := range remove {
		if o := m.taggedHandler[tag]; o != nil {
			old = append(old, o)
			delete(m.taggedHandler, tag)
		}
	}
	m.tagsCache = &sync.Map{}
	if defaultTag != "" {
		m.defaultHandler = m.taggedHandler[defaultTag]
	} else if m.defaultHandler != nil && m.taggedHandler[m.defaultHandler.Tag()] != m.defaultHandler {
		// The default was replaced under its tag: follow it; removed: no default.
		m.defaultHandler = m.taggedHandler[m.defaultHandler.Tag()]
	}
	return old, nil
}
