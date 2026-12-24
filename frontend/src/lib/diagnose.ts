// What to tell the person and what to offer, per failed step. Pure: covered by tests.
import type { Settings, Status } from './types';

export type ActionId =
  | 'retry' | 'auto' | 'probe' | 'servers' | 'updateSub' | 'subs' | 'support'
  | 'updateCore' | 'logs' | 'useProxy' | 'fragment' | 'disconnect' | 'restartAdmin';

export interface Advice { title: string; hint: string; actions: { id: ActionId; label: string; primary?: boolean }[] }

/** `admin`: does the app run with administrator rights (IsAdmin); undefined when unknown. */
export function advise(st: Status, s: Settings | null, hasSupport: boolean, admin?: boolean): Advice {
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
      if (s?.mode !== 'tun') {
        return {
          title: 'Не удалось включить системный прокси',
          hint: 'Что-то мешает изменить прокси Windows. Попробуйте режим TUN.',
          actions: [{ id: 'retry', label: 'Подключиться снова', primary: true }, { id: 'logs', label: 'Открыть журнал' }],
        };
      }
      if (admin === false) {
        return {
          title: 'Для TUN нужны права администратора',
          hint: 'Луч перезапустится от имени администратора и сам подключится. Или подключитесь через системный прокси: он работает без прав.',
          actions: [{ id: 'restartAdmin', label: 'Перезапустить от администратора', primary: true }, { id: 'useProxy', label: 'Подключиться через прокси' }],
        };
      }
      if (admin === true) {
        // Rights are there: asking to confirm the Windows prompt again would be wrong.
        return {
          title: 'Сетевой адаптер TUN не создался',
          hint: 'Права администратора у Луча есть, значит мешает другое: чаще всего другая VPN-программа, антивирус или старый адаптер Wintun. Закройте другие VPN и подключитесь снова. Пока можно работать через прокси.',
          actions: [{ id: 'retry', label: 'Подключиться снова', primary: true }, { id: 'useProxy', label: 'Подключиться через прокси' }, { id: 'logs', label: 'Открыть журнал' }],
        };
      }
      return {
        title: 'Режим TUN не включился',
        hint: 'Причина в тексте выше и в журнале. Пока можно подключиться через системный прокси: он работает без прав администратора.',
        actions: [{ id: 'useProxy', label: 'Подключиться через прокси', primary: true }, { id: 'retry', label: 'Подключиться снова' }, { id: 'logs', label: 'Открыть журнал' }],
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
