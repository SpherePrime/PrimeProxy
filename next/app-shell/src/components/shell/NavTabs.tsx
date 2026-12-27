import { NAV_PAGES, PageId } from "./pages";

interface NavTabsProps {
  current: PageId;
  onNavigate: (page: PageId) => void;
  variant?: "top" | "bottom";
}

export function NavTabs({ current, onNavigate, variant = "top" }: NavTabsProps) {
  return (
    <nav className={`nav ${variant === "bottom" ? "nav--bottom" : ""}`} aria-label="Разделы">
      {variant === "top" && <span className="nav__selection" aria-hidden style={{ transform: `translateX(${NAV_PAGES.findIndex(page => page.id === current) * 100}%)` }} />}
      {NAV_PAGES.map((page) => {
        const Icon = page.icon;
        const active = page.id === current;
        return (
          <button
            key={page.id}
            type="button"
            className={`nav__item ${active ? "is-active" : ""}`}
            onClick={() => onNavigate(page.id)}
            aria-current={active ? "page" : undefined}
            aria-label={page.title}
            title={page.title}
          >
            <Icon size={16} />
            <span className="nav__label">{page.id === "cloudflare" ? "WARP" : page.id === "logs" ? "Логи" : page.title}</span>
          </button>
        );
      })}
    </nav>
  );
}
