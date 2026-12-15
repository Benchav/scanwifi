import { LogOut, X } from "lucide-react";
import { useEffect, useRef } from "react";

interface ExitDialogProps {
  exiting: boolean;
  onCancel: () => void;
  onConfirm: () => void;
}

export function ExitDialog({ exiting, onCancel, onConfirm }: ExitDialogProps) {
  const dialogRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const previousFocus = document.activeElement as HTMLElement | null;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const timer = window.setTimeout(() => {
      dialogRef.current?.querySelector<HTMLElement>('[data-autofocus="true"]')?.focus();
    }, 30);
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !exiting) {
        event.preventDefault();
        onCancel();
      }
    };
    document.addEventListener("keydown", onKeyDown);
    return () => {
      window.clearTimeout(timer);
      document.removeEventListener("keydown", onKeyDown);
      document.body.style.overflow = previousOverflow;
      previousFocus?.focus?.();
    };
  }, [exiting, onCancel]);

  return (
    <div
      className="pwa-backdrop"
      role="presentation"
      onClick={() => {
        if (!exiting) onCancel();
      }}
    >
      <section
        ref={dialogRef}
        className="exit-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="exit-dialog-title"
        onClick={(event) => event.stopPropagation()}
      >
        <div className="exit-dialog__head">
          <span className="exit-dialog__icon">
            <LogOut size={20} />
          </span>
          <div>
            <span className="panel__eyebrow">Cerrar aplicación</span>
            <h2 id="exit-dialog-title">¿Salir de Scan WiFi JoshBen?</h2>
          </div>
          <button
            type="button"
            className="icon-btn"
            onClick={onCancel}
            disabled={exiting}
            aria-label="Cancelar cierre"
          >
            <X size={18} />
          </button>
        </div>
        <p>
          Se cerrará esta ventana y se detendrán el servicio local, la bandeja y los procesos de la
          aplicación.
        </p>
        <div className="pwa-inline-note">
          Para abrirla de nuevo usa <strong>Abrir Scan WiFi JoshBen</strong> en Inicio o inicia
          sesión de nuevo.
        </div>
        <div className="exit-dialog__actions">
          <button
            type="button"
            className="btn btn--ghost"
            onClick={onCancel}
            disabled={exiting}
            data-autofocus="true"
          >
            Cancelar
          </button>
          <button
            type="button"
            className="btn btn--danger"
            onClick={onConfirm}
            disabled={exiting}
          >
            <LogOut size={16} />
            {exiting ? "Cerrando..." : "Salir y cerrar"}
          </button>
        </div>
      </section>
    </div>
  );
}
