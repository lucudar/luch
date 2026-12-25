import { Call, Events, Clipboard, Browser } from '@wailsio/runtime';
import type { Api, EventName } from './api';

// Fully qualified Wails v3 service name: "<go package path>.<Type>".
// Override at build time with VITE_APP_SERVICE if the service lives elsewhere.
const SERVICE: string = import.meta.env.VITE_APP_SERVICE ?? 'luch/internal/app.App';

const call = (method: string, ...args: unknown[]): Promise<any> =>
  Call.ByName(`${SERVICE}.${method}`, ...args) as Promise<any>;

const methods = [
  'AddSubscription', 'UpdateSubscription', 'RemoveSubscription', 'ListSubscriptions', 'ListServers',
  'ImportText', 'Connect', 'Disconnect', 'GetStatus', 'ProbeAll', 'GetSettings', 'SaveSettings',
  'ListProfiles', 'ImportProfile', 'ListProcesses', 'CoreVersion', 'UpdateCore', 'GetLogs',
  'ExportDiagnostics', 'GetReportProgress', 'RevealFile', 'GetProbes',
  'IsAdmin', 'RestartAsAdmin', 'ProbeServer', 'CheckSites', 'GetUsage', 'ImportImage', 'ConfirmImport', 'CoreVersions',
] as const;

export function createWailsApi(): Api {
  const api: Record<string, unknown> = {};
  for (const m of methods) api[m] = (...a: unknown[]) => call(m, ...a);
  api.on = (event: EventName, cb: (d: any) => void) => {
    const off = Events.On(event, (ev: any) => cb(ev && 'data' in ev ? ev.data : ev));
    return typeof off === 'function' ? off : () => Events.Off(event);
  };
  // Native clipboard first (WebView2 on Windows); the browser API covers server mode.
  api.readClipboard = async () => {
    try {
      const t = await Clipboard.Text();
      if (t) return t;
    } catch { /* fall through */ }
    return (await navigator.clipboard?.readText?.().catch(() => '')) ?? '';
  };
  api.writeClipboard = (t: string) => Clipboard.SetText(t).then(() => undefined);
  api.openURL = (u: string) => void Browser.OpenURL(u);
  return api as unknown as Api;
}
