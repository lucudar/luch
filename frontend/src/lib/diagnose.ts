// What to tell the person and what to offer, per failed step. Pure: covered by tests.
import type { Settings, Status } from './types';

export type ActionId =
  | 'retry' | 'auto' | 'probe' | 'servers' | 'updateSub' | 'subs' | 'support'
  | 'updateCore' | 'logs' | 'useProxy' | 'fragment' | 'disconnect';

export interface Advice { title: string; hint: string; actions: { id: ActionId; label: string; primary?: boolean }[] }

export function advise(st: Status, s: Settings | null, hasSupport: boolean): Advice {
  const extra = hasSupport ? [{ id: 'support' as const, label: 'Написать в поддержку' }] : [];
  switch (st.step) {
    case 'sub':
      return {
        title: 'Подписка не отдала серверы',
        hint: 'Обычно закончился срок или трафик. Обновите подписку, а если не поможет, проверьте оплату у сервиса.',
        actions: [{ id: 'updateSub', label: 'Обновить подписку', primary: true }, { id: 'subs', label: 'Открыть подписки' }, ...extra],
      };
    case 'server':
      return {
        title: 'Подходящий сервер не найден',
        hint: 'Блокировки меняются в течение дня: проверим все серверы заново.',
        actions: [{ id: 'probe', label: 'Проверить все заново', primary: true }, { id: 'servers', label: 'Выбрать вручную' }, ...extra],
      };
    case 'core':
      return {
        title: 'Ядро Xray не запустилось',
        hint: 'Обычно мешает другая VPN-программа или антивирус. Закройте их и подключитесь снова.',
        actions: [{ id: 'retry', label: 'Подключиться снова', primary: true }, { id: 'updateCore', label: 'Обновить ядро' }, { id: 'logs', label: 'Открыть журнал' }],
      };
    case 'net':
      return s?.mode === 'tun'
        ? {
            title: 'Windows не дала создать сетевой адаптер',
            hint: 'Режиму TUN нужны права администратора. Подтвердите запрос Windows или подключитесь через системный прокси.',
            actions: [{ id: 'useProxy', label: 'Подключиться через прокси', primary: true }, { id: 'retry', label: 'Подключиться снова' }, { id: 'logs', label: 'Открыть журнал' }],
          }
        : {
            title: 'Не удалось включить системный прокси',
            hint: 'Что-то мешает изменить прокси Windows. Попробуйте режим TUN.',
            actions: [{ id: 'retry', label: 'Подключиться снова', primary: true }, { id: 'logs', label: 'Открыть журнал' }],
          };
    case 'check':
      return {
        title: 'Сервер отвечает, но трафик не идёт',
        hint: 'Так выглядит блокировка по содержимому. Поможет сервер с другим транспортом: XHTTP, Reality или Hysteria2' +
          (s?.fragment === 'off' ? ', или фрагментация TLS.' : '.'),
        actions: [
          { id: 'auto', label: 'Подобрать другой сервер', primary: true },
          ...(s?.fragment === 'off' ? [{ id: 'fragment' as const, label: 'Включить фрагментацию' }] : []),
          { id: 'servers', label: 'Выбрать вручную' },
        ],
      };
    default:
      return {
        title: 'Подключение прервалось',
        hint: 'Попробуйте ещё раз. В журнале видно, на чём остановилось.',
        actions: [{ id: 'retry', label: 'Подключиться снова', primary: true }, { id: 'logs', label: 'Открыть журнал' }],
      };
  }
}
