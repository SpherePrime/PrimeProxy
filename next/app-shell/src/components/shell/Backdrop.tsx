import { useRef } from "react";
import { usePointerGlow } from "../../hooks/usePointerGlow";

export function Backdrop() {
  const cursorRef = useRef<HTMLSpanElement>(null);
  usePointerGlow(cursorRef);

  return (
    <div className="backdrop" aria-hidden="true">
      <span className="backdrop__facets"><i /><i /><i /></span>
      <span className="backdrop__facets"><i /><i /><i /></span>
      <span className="backdrop__cursor" ref={cursorRef} />
    </div>
  );
}
