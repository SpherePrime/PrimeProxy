import { MetaGrid } from "../ui/MetaGrid";
import { PowerButton } from "../ui/PowerButton";
import { strategyLabel } from "./strategyCheck";
import type { BypassModel } from "./useBypass";

function targetSummary(model: BypassModel): string {
  const count = model.enabledTargets.length;
  if (count === 0) return "ничего не выбрано";
  if (count <= 3) return model.enabledTargets.join(", ");
  return `${model.enabledTargets.slice(0, 2).join(", ")} и ещё ${count - 2}`;
}

function stateCopy(model: BypassModel) {
  if (model.offline) {
    return { word: <>Нет связи</>, note: "Ядро не отвечает. Повторяем подключение…" };
  }
  if (!model.status || !model.presets.length) {
    return { word: <>Подключение…</>, note: "Проверяем ядро и загружаем профили." };
  }
  if (model.elevating) {
    return {
      word: <>Подтвердите права…</>,
      note: "После подтверждения PrimeBypass перезапустится.",
    };
  }
  if (model.strategyProgress) {
    return { word: <>Подбор стратегий</>, note: model.strategyProgress.applying ? "Применяем стратегию…" : "Возвращаем прежние настройки…" };
  }
  if (model.benchmarkingTarget) {
    return { word: <>Живой тест…</>, note: `Проверяем профили для ${model.benchmarkingTarget}.` };
  }
  if (model.changingWarp) {
    return { word: <>Настройка WARP…</>, note: "Проверяем маршруты выбранных сервисов." };
  }
  if (model.busy) {
    return {
      word: <>{model.stopping ? "Выключаю" : model.granting || model.awaitingGrant ? "Подтверждение" : "Запускаю"}…</>,
      note: model.stopping ? "Останавливаем движок и проверяем его состояние." : "Готовим профили для запуска.",
    };
  }
  if (model.autoRunning) {
    return {
      word: <>Проверяю сервисы…</>,
      note: `Проверено: ${model.autoProgress.done} из ${model.autoProgress.total}.`,
    };
  }
  if (model.effectiveMode === "system") {
    return {
      word: model.running ? <>Обход <em>включён</em></> : <>Обход выключен</>,
      note: model.systemStrategy
        ? `Стратегия: ${strategyLabel(model.systemStrategy)}`
        : "Стратегия не выбрана.",
    };
  }
  if (model.running) {
    return {
      word: (
        <>
          Обход <em>включён</em>
        </>
      ),
      note:
        model.effectiveMode === "auto"
          ? `С обходом: ${model.autoBlockedCount}. Остальные — напрямую.`
          : `Работает: ${targetSummary(model)}.`,
    };
  }
  return {
    word: <>Обход выключен</>,
    note:
      model.effectiveMode === "auto"
        ? "Подберём профили для недоступных сайтов."
        : model.enabledTargets.length
          ? `Выбрано: ${targetSummary(model)}.`
          : "Выберите сервисы или добавьте сайт.",
  };
}

export function BypassHero({ model }: { model: BypassModel }) {
  const copy = stateCopy(model);
  const rightsLabel = !model.rightsKnown ? "неизвестно" : model.rightsGranted ? "есть" : "нужен запрос";
  const rightsTone = !model.rightsKnown ? "tone-mute" : model.rightsGranted ? "tone-ok" : "tone-warn";

  return (
    <section className={`hero hero--compact ${model.running ? "is-on" : ""}`} aria-busy={model.busy || model.autoRunning}>
      <PowerButton
        on={model.running}
        busy={model.busy}
        disabled={!model.status || (!model.running && (model.status.root === null || (model.effectiveMode === "system" && !model.systemStrategy))) || !model.presets.length || model.offline || model.autoRunning}
        label={model.busy ? "подождите" : model.running ? "выключить" : "включить"}
        onClick={() => void (model.running ? model.stop() : model.start())}
      />

      <div className="hero__state">
        <span className="eyebrow">PrimeBypass</span>
        <h1 className="hero__word" aria-live="polite">
          {copy.word}
        </h1>
        <p className="hero__note">{copy.note}</p>
        <MetaGrid
          className="hero__meta"
          items={[
            {
              label: "Режим",
              value: { auto: "автоподбор", profiles: "выборочно", system: "вся система" }[model.effectiveMode],
              tone: model.effectiveMode === "auto" ? "tone-ok" : undefined,
            },
            model.effectiveMode === "system" ? { label: "Трафик", value: "веб" } : {
              label: "Сервисы",
              value:
                model.effectiveMode === "auto"
                  ? `${model.autoBlockedCount} выбрано`
                  : `${model.enabledTargets.length} выбрано`,
            },
            {
              label: "Движок",
              value: model.status?.engine ?? "—",
              tone: model.running ? "tone-ok" : "tone-mute",
            },
            { label: "Права", value: rightsLabel, tone: rightsTone },
          ]}
        />
      </div>
    </section>
  );
}
