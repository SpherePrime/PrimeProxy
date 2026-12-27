import { useId, useRef, useState } from "react";
import { Maximize, QrCode, Smartphone, Wifi, X } from "lucide-react";
import { QRCodeSVG } from "qrcode.react";
import { setTgFirewall } from "../../api";
import { Dropdown } from "../ui/Dropdown";
import { Notice } from "../ui/Notice";
import { Switch } from "../ui/Switch";
import { phoneProxyLink, TgModel } from "./useTgProxy";

const stages = {
  rejected: "Другая подсеть. Если это ваш телефон, остановите прокси и укажите его в поле «IPv4 телефона».",
  check: "Порт доступен. Теперь откройте QR-код Telegram и подтвердите подключение.",
  incomplete: "Порт доступен, но устройство не завершило подключение. Повторите попытку в Telegram.",
  invalid: "Не удалось распознать MTProto. Удалите старый прокси в Telegram и отсканируйте новый код.",
  routing: "MTProto распознан. Ждём ответа Telegram…",
  unavailable: "MTProto распознан, но прокси не смог открыть маршрут до Telegram.",
  no_reply: "Маршрут до Telegram открыт, но данные на телефон не пришли. Проверьте подключение через Telegram Desktop.",
  disconnected: "Данные Telegram передавались. Соединение закрыто.",
};

function PhoneQr({ link, check }: { link: string; check: string }) {
  const [mode, setMode] = useState<"telegram" | "check" | null>(null);
  const [webLink, setWebLink] = useState(false);
  const dialog = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  const testing = mode === "check";
  const value = testing ? check : webLink ? link : link.replace("https://t.me/", "tg://");
  const title = testing ? "Проверка порта" : "Подключение прокси Telegram";
  const scanHint = testing ? "Откройте QR-код камерой телефона, чтобы проверить доступность порта." : "Отсканируйте код телефоном и подтвердите подключение в Telegram.";
  return (
    <div className="tg-qr">
      <div className="tg-qr__actions">
        <button type="button" className="btn btn--accent btn--sm" aria-expanded={mode === "telegram"} onClick={() => setMode(mode === "telegram" ? null : "telegram")}>
          <QrCode size={16} aria-hidden />{mode === "telegram" ? "Скрыть QR-код" : "QR-код Telegram"}
        </button>
        <button type="button" className="btn btn--outline btn--sm" aria-expanded={testing} onClick={() => setMode(testing ? null : "check")}>
          <Wifi size={16} aria-hidden />{testing ? "Скрыть проверку" : "Проверить связь"}
        </button>
      </div>
      {mode && <div className="tg-qr__body">
        <QRCodeSVG value={value} size={196} level="M" marginSize={4} title={title} />
        {testing ? <div>
          <h3>Откройте на телефоне</h3>
          <p>Сканируйте камерой или введите в браузере <span className="mono">{check}</span>. На странице должно появиться «Порт доступен».</p>
          <p className="hint">Нет ответа? Проверьте, что Wi-Fi не гостевой, устройства не изолированы, а брандмауэр Windows разрешает вход на этот порт. На iPhone разрешите Telegram доступ к локальной сети.</p>
        </div> : <div>
          <h3>Откройте камеру телефона</h3>
          <p>Подключитесь к домашнему Wi-Fi, наведите камеру на код и подтвердите подключение в Telegram.</p>
          <p className="hint">По умолчанию QR открывает Telegram напрямую. Если камера не распознаёт код, попробуйте ссылку через t.me.</p>
          <button type="button" className="btn btn--outline btn--sm" onClick={() => setWebLink(!webLink)}>
            {webLink ? "Открывать напрямую" : "Использовать t.me"}
          </button>
          <p className="hint">В коде есть секрет прокси. Не делитесь снимком экрана.</p>
        </div>}
      </div>}
      {mode && <>
        <button type="button" className="btn btn--outline btn--sm tg-qr__expand" onClick={() => dialog.current?.showModal()}>
          <Maximize size={16} aria-hidden /> На весь экран
        </button>
        <dialog ref={dialog} className="tg-qr-screen" aria-labelledby={titleId}>
          <div className="tg-qr-screen__layout">
            <button type="button" className="btn btn--outline btn--sm tg-qr-screen__close" onClick={() => dialog.current?.close()}>
              <X size={16} aria-hidden /> Закрыть
            </button>
            <div className="tg-qr-screen__content">
              <h3 id={titleId}>{title}</h3>
              <QRCodeSVG value={value} size={512} level="M" marginSize={4} title={title} />
              <p>{scanHint}</p>
              {!testing && <p className="hint">Не делитесь снимком экрана: в QR-коде есть секрет прокси.</p>}
            </div>
          </div>
        </dialog>
      </>}
    </div>
  );
}

export function PhoneAccess({ model }: { model: TgModel }) {
  const { share, running, networks, status } = model;
  const link = phoneProxyLink(status);
  const network = status?.lan;
  const event = status?.phone;
  const [firewallPending, setFirewallPending] = useState(false);
  const [firewallError, setFirewallError] = useState("");
  const devices = status?.devices ?? [];
  async function changeFirewall(enabled: boolean) {
    setFirewallPending(true);
    setFirewallError("");
    try { await setTgFirewall(enabled); }
    catch (error) { setFirewallError((error as Error).message); }
    finally { setFirewallPending(false); }
  }
  const warning = event && ["rejected", "invalid", "unavailable", "no_reply", "incomplete"].includes(event[1]);
  return (
    <section className="panel tg-phone">
      <div className="tg-phone__head">
        <Smartphone size={21} aria-hidden />
        <div>
          <h2 className="panel__title">Доступ с телефона</h2>
          <p className="panel__note">{network ? `${network.name} · ${network.ip}:${status.port}${network.phone_ip ? ` · Допущен также ${network.phone_ip}` : ""}` : running ? "Остановите прокси, чтобы включить доступ по локальной сети." : "Прокси остановлен. Включите доступ с телефона и запустите прокси для ПК и телефона."}</p>
        </div>
        <Switch label="Доступ с телефона" on={running ? Boolean(network) : share} disabled={!status || running || model.busy} onToggle={model.toggleShare} />
      </div>
      {share && !running && status && <div className="tg-phone__setup">
        {!networks ? <p role="status">Ищу сетевые адреса…</p> : !networks.length ? (
          <Notice tone="warn">{model.networkError || "Нет локального IPv4. Подключите компьютер к роутеру по кабелю или Wi-Fi."}</Notice>
        ) : <>
          <div className="field">
            <span className="field__label">Сеть компьютера</span>
            <Dropdown label="Сеть компьютера" value={model.lanIp} placeholder="Выберите сеть" disabled={model.busy}
              options={networks.map(net => ({ value: net.ip, label: `${net.name} · ${net.ip}` }))}
              onChange={ip => { if (ip !== model.lanIp) { model.setSelectedIp(ip); model.setPhoneIp(""); } }} />
          </div>
          <label className="field">
            <span className="field__label">IPv4 телефона · необязательно</span>
            <input className="input input--mono" placeholder="IPv4 телефона" maxLength={15} disabled={model.busy} value={model.phoneIp} onChange={event => model.setPhoneIp(event.target.value)} />
          </label>
          <button type="button" className="btn btn--accent" disabled={!model.canStart || model.busy} onClick={() => void model.connect()}>Запустить для ПК и телефона</button>
          <p className="hint">Разрешена домашняя подсеть и, если указан, один дополнительный адрес. При автозапуске — только ПК.</p>
        </>}
      </div>}
      {link && network && <>
        <PhoneQr key={link} link={link} check={`http://${network.ip}:${status.port}/check`} />
        {status.firewall_available && network.phone_ip && !status.firewall_enabled && <div>
          <button type="button" className="btn btn--outline btn--sm" disabled={firewallPending || model.busy} onClick={() => void changeFirewall(true)}>Разрешить в брандмауэре Windows</button>
          <p className="hint">Только {network.phone_ip} → {network.ip}:{status.port} (TCP). Если роутер не соединяет подсети, это не поможет.</p>
        </div>}
        {!!devices.length && <section className="tg-phone-devices" aria-label="Устройства прокси">
          <h3>Устройства прокси</h3>
          <ul>{devices.map(device => <li key={device.ip}><code>{device.ip}</code> · {device.forwarding_connections > 0 ? `Передача данных · соединений: ${device.forwarding_connections}` : device.last_stage === "forwarding" ? "Передача данных" : stages[device.last_stage]}</li>)}</ul>
        </section>}
        {!devices.length && (status.phone_active > 0 ? <Notice tone="ok">Telegram передаёт данные на устройство в локальной сети.</Notice> : event ? (
          <Notice tone={warning ? "warn" : "hint"}>{event[0]} · {stages[event[1]]}</Notice>
        ) : <p className="hint" role="status">Пока ни одного запроса с телефона. Откройте проверку связи на телефоне.</p>)}
      </>}
      {status?.firewall_available && (status.firewall_enabled || !running && share) && <button type="button" className="btn btn--outline btn--sm" disabled={firewallPending || model.busy} onClick={() => void changeFirewall(false)}>Удалить правило Windows</button>}
      {firewallError && <Notice tone="error">{firewallError}</Notice>}
    </section>
  );
}
