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
  if (!model.status || !model.presets.length) {
    return { word: <>Подключение…</>, note: "Проверяем ядро и загружаем профили." };
  }
  if (model.elevating) {
    return {
      word: <>Подтвердите права…</>,
      note: "Windows спрашивает разрешение. После подтверждения приложение перезапустится с правами администратора.",
    };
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
      note: `Авто-подбор: проверено ${model.autoProgress.done} из ${model.autoProgress.total}. Ищу оптимальные профили${model.excludeGames ? " (игры не затрагиваются)" : ""}.`,
    };
  }
  if (model.effectiveMode === "system") {
    return {
      word: model.running ? <>Обход <em>включён</em></> : <>Обход выключен</>,
      note: model.systemStrategy
        ? `${model.running ? "Работает" : "Выбрана"} стратегия «${model.systemStrategy}» для веб-трафика всей системы.`
        : "Выберите стратегию для всей системы в профилях обхода.",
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
          ? `Автоподбор профилей для сервисов: ${model.autoBlockedCount}. Остальные подключения идут напрямую.`
          : `Работает: ${targetSummary(model)}.`,
    };
  }
  return {
    word: <>Обход выключен</>,
    note:
      model.effectiveMode === "auto"
        ? "Проверим доступность сайтов и подберём профили для тех, которые не открываются напрямую."
        : model.enabledTargets.length
          ? `Нажмите «Включить», чтобы применить обход для: ${targetSummary(model)}.`
          : "Выберите сервисы ниже или добавьте домен в разделе «Мои сайты».",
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
              value: !model.status ? "—" : model.running ? `PID ${model.status.pid ?? "—"}` : "выключен",
              tone: model.running ? "tone-ok" : "tone-mute",
            },
            { label: "Права", value: rightsLabel, tone: rightsTone },
          ]}
        />
      </div>
    </section>
  );
}
