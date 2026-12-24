import type { Settings } from './types';

/**
 * A click on "Подключиться" at a server. Go's Connect saves the chosen server itself, so the
 * page only updates its own copy of the settings. 0.3.2 also called SaveSettings, which in Go
 * reconnects while the VPN is on: two connections in a row for one click.
 */
export function connectToServer(
  settings: Settings | null,
  id: string,
  connect: (id: string) => Promise<unknown>,
): { settings: Settings | null; result: Promise<unknown> } {
  return { settings: settings ? { ...settings, serverID: id } : settings, result: connect(id) };
}
