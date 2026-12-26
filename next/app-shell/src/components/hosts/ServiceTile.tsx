import { countIn, Service } from "../../data/hostsServices";
import { IconWarning } from "../Icons";
import { ServiceBadge } from "../ServiceBadge";
import { Switch } from "../ui/Switch";

interface ServiceTileProps {
  service: Service;
  desired: Set<string>;
  current: Set<string>;
  unresolved: Set<string>;
  disabled: boolean;
  onToggle: (service: Service) => void;
}

export function ServiceTile({ service, desired, current, unresolved, disabled, onToggle }: ServiceTileProps) {
  const failed = service.domains.filter((domain) => unresolved.has(domain));
  const inDesired = countIn(desired, service.domains);
  const inFile = countIn(current, service.domains);
  const total = service.domains.length;
  const allOn = inDesired === total;
  const partial = inDesired > 0 && !allOn;
  const pending = inDesired !== inFile;

  return (
    <article
      className={`tile ${allOn ? "is-on" : ""} ${partial ? "is-partial" : ""} ${failed.length ? "has-dns-issue" : ""}`}
      title={failed.length ? `Нет IP: ${failed.join(", ")}` : service.domains.join("\n")}
    >
      <div className="tile__row">
        <button
          type="button"
          className="tile__main"
          onClick={() => onToggle(service)}
          disabled={disabled}
          aria-pressed={partial ? "mixed" : allOn}
        >
          <ServiceBadge name={service.title} size={36} />
          <span className="tile__text">
            <span className="tile__name">
              {service.title}
              {pending && !failed.length && <span className="tile__pending" title="Ещё не записано в hosts" />}
            </span>
            {failed.length ? (
              <span className="tile__dns-issue">
                <IconWarning size={13} /> Нет IP: {failed.length} из {total}
              </span>
            ) : (
              <span className="tile__desc">{partial ? `частично: ${inDesired} из ${total}` : service.note}</span>
            )}
          </span>
        </button>
        <Switch on={allOn} label={`Разблокировать ${service.title}`} onToggle={() => onToggle(service)} disabled={disabled} />
      </div>
    </article>
  );
}
