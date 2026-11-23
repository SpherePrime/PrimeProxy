import { MetaGrid } from "../ui/MetaGrid";
import { PowerButton } from "../ui/PowerButton";
import type { BypassModel } from "./useBypass";

function targetSummary(model: BypassModel): string {
  const count = model.enabledTargets.length;
  if (count === 0) return "ничего не выбрано";
  if (count <= 3) return model.enabledTargets.join(", ");
  return `${model.enabledTargets.slice(0, 2).join(", ")} и ещё ${count - 2}`;
}

function stateCopy(model: BypassModel) {
  if (model.offline) {
    return { word: <>Нет связи</>, note: "Ядро не отвечает. Проверьте, запущен ли primecore-server." };
  }
  if (model.elevating) {
    return {
      word: <>Подтвердите права…</>,
      note: "Windows спрашивает разрешение. После «Да» приложение перезапустится и сразу включит обход.",
    };
  }
  if (model.busy) {
    return {
      word: <>{model.stopping ? "Выключаю" : model.granting || model.awaitingGrant ? "Подтверждение" : "Запускаю"}…</>,
      note: "Пара секунд — собираю план запуска.",
    };
  }
  if (model.autoRunning) {
    return {
      word: <>Проверяю сервисы…</>,
      note: `Авто-подбор: проверено ${model.autoProgress.done} из ${model.autoProgress.total}. Ищу оптимальные профили${model.excludeGames ? " (игры не затрагиваются)" : ""}.`,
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
          ? `Умный авто-режим: защищено ${model.autoBlockedCount} сервисов, остальные идут напрямую без задержек${model.excludeGames ? " (игры не затрагиваются)" : ""}.`
          : `Работает: ${targetSummary(model)}.`,
    };
  }
  return {
    word: <>Обход выключен</>,
    note:
      model.effectiveMode === "auto"
        ? `Умный режим: автоматически проверяет доступность сайтов, выставляет лучший профиль из Топ-5 для заблокированных и пропускает работающие напрямую${model.excludeGames ? " (игры не затрагиваются)" : ""}.`
        : `Нажмите кнопку — обход включится выборочно для отмеченных сервисов: ${targetSummary(model)}.`,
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
        disabled={model.offline}
        label={model.busy ? "подождите" : model.running ? "выключить" : "включить"}
        onClick={() => void (model.running ? model.stop() : model.start())}
      />

      <div className="hero__state">
        <span className="eyebrow">Обход ({model.status?.engine ?? "winws2"})</span>
        <h1 className="hero__word" aria-live="polite">
          {copy.word}
        </h1>
        <p className="hero__note">{copy.note}</p>
        <MetaGrid
          className="hero__meta"
          items={[
            {
              label: "Режим",
              value: model.effectiveMode === "auto" ? "авто-подбор" : "выборочно",
              tone: model.effectiveMode === "auto" ? "tone-ok" : undefined,
            },
            {
              label: "Сервисы",
              value:
                model.effectiveMode === "auto"
                  ? `${model.autoBlockedCount} под защитой`
                  : `${model.enabledTargets.length} выбрано`,
            },
            {
              label: "Движок",
              value: model.running ? `PID ${model.status?.pid ?? "—"}` : "выключен",
              tone: model.running ? "tone-ok" : "tone-mute",
            },
            { label: "Права", value: rightsLabel, tone: rightsTone },
          ]}
        />
      </div>
    </section>
  );
}
