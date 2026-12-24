import type { Api } from './api';
import { createWailsApi } from './wails';

// Test data exists only in `npm run dev` (with ?mock=...) and in `vite build --mode mock`
// (screenshots of every state). In the production build MOCK_ENABLED is a compile-time
// false, so the dynamic import below and the whole mock module are dropped from dist/.
// Without the Go side the production app shows an error screen, never fake data.
const MOCK_ENABLED = import.meta.env.DEV || import.meta.env.MODE === 'mock';
const params = new URLSearchParams(location.search);

export const isMock: boolean = MOCK_ENABLED && (params.has('mock') || import.meta.env.MODE === 'mock');
export const api: Api = MOCK_ENABLED && isMock
  ? (await import('./mock')).createMock(params.get('mock') || 'off')
  : createWailsApi();
export type { Api };
