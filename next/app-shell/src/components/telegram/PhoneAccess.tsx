import { useState } from "react";
import { QrCode, Smartphone } from "lucide-react";
import { QRCodeSVG } from "qrcode.react";
import { Notice } from "../ui/Notice";
import { Switch } from "../ui/Switch";
import { phoneProxyLink, TgModel } from "./useTgProxy";

function PhoneQr({ link }: { link: string }) {
  const [visible, setVisible] = useState(false);
  return (
    <div className="tg-qr">
      <button type="button" className="btn btn--outline btn--sm" aria-expanded={visible} onClick={() => setVisible(!visible)}>
        <QrCode size={16} aria-hidden />{visible ? "Скрыть QR-код" : "Показать QR-код"}
      </button>
      {visible && <div className="tg-qr__body">
        <QRCodeSVG value={link} size={196} level="M" marginSize={4} title="Подключение прокси Telegram" />
        <div>
          <h3>Откройте камеру телефона</h3>
          <p>Подключитесь к Wi-Fi того же роутера, наведите камеру на код и подтвердите подключение в Telegram.</p>
          <p className="hint">В коде есть секрет прокси. Не делитесь снимком экрана.</p>
        </div>
      </div>}
    </div>
  );
}

export function PhoneAccess({ model }: { model: TgModel }) {
  const { share, running, networks, status } = model;
  const link = phoneProxyLink(status);
  const network = status?.lan;
  return (
    <section className="panel tg-phone">
      <div className="tg-phone__head">
        <Smartphone size={21} aria-hidden />
        <div>
          <h2 className="panel__title">Доступ с телефона</h2>
          <p className="panel__note">{network ? `${network.name} · ${network.ip}:${status.port}` : running ? "Остановите прокси, чтобы включить доступ по локальной сети." : "Телефон — по Wi-Fi, компьютер — по кабелю или Wi-Fi того же роутера."}</p>
        </div>
        <Switch label="Доступ с телефона" on={share} disabled={!status || running || model.busy} onToggle={model.toggleShare} />
      </div>
      {share && !running && status && <div className="tg-phone__setup">
        {!networks ? <p role="status">Ищу сетевые адреса…</p> : !networks.length ? (
          <Notice tone="warn">{model.networkError || "Нет локального IPv4. Подключите компьютер к роутеру по кабелю или Wi-Fi."}</Notice>
        ) : <>
          <label className="field">
            <span className="field__label">Сеть компьютера</span>
            <select className="select" value={model.lanIp} disabled={model.busy} onChange={event => model.setSelectedIp(event.target.value)}>
              {!model.lanIp && <option value="" disabled>Выберите сеть</option>}
              {networks.map(net => <option key={net.ip} value={net.ip}>{net.name} · {net.ip}</option>)}
            </select>
          </label>
          <button type="button" className="btn btn--accent" disabled={!model.canStart || model.busy} onClick={() => void model.connect()}>Запустить для ПК и телефона</button>
          <p className="hint">Только для доверенной сети. При автозапуске прокси будет доступен только на ПК.</p>
        </>}
      </div>}
      {link && <>
        <PhoneQr key={link} link={link} />
        <p className="hint">Нет связи? Проверьте, разрешён ли порт {status?.port} в брандмауэре частной сети и не изолированы ли устройства на роутере. Чтобы закрыть доступ, остановите прокси.</p>
      </>}
    </section>
  );
}
