import { AlertTriangle, CheckCircle2, Info, X } from "lucide-react";
import type { ToastMessage } from "../types";

interface ToastHostProps {
  toasts: ToastMessage[];
  onDismiss: (id: number) => void;
}

export function ToastHost({ toasts, onDismiss }: ToastHostProps) {
  return (
    <div className="toast-host" aria-live="polite">
      {toasts.map((toast) => {
        const Icon =
          toast.kind === "success" ? CheckCircle2 : toast.kind === "error" ? AlertTriangle : Info;
        return (
          <div className={`toast toast--${toast.kind}`} key={toast.id}>
            <span className="toast__icon">
              <Icon size={18} />
            </span>
            <div className="toast__copy">
              <strong>{toast.title}</strong>
              {toast.message && <span>{toast.message}</span>}
            </div>
            <button type="button" onClick={() => onDismiss(toast.id)} aria-label="Cerrar aviso">
              <X size={15} />
            </button>
          </div>
        );
      })}
    </div>
  );
}
