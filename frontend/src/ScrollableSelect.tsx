import { useEffect, useId, useRef, useState } from "react";

interface SelectOption {
  value: string;
  label: string;
}

interface ScrollableSelectProps {
  value: string;
  options: SelectOption[];
  placeholder: string;
  disabled?: boolean;
  ariaLabel: string;
  onChange: (value: string) => void;
}

export function ScrollableSelect({
  value,
  options,
  placeholder,
  disabled = false,
  ariaLabel,
  onChange,
}: ScrollableSelectProps) {
  const [open, setOpen] = useState(false);
  const containerRef = useRef<HTMLDivElement>(null);
  const listboxId = useId();
  const selected = options.find((option) => option.value === value);

  useEffect(() => {
    function closeOnOutsidePointer(event: MouseEvent): void {
      if (!containerRef.current?.contains(event.target as Node)) {
        setOpen(false);
      }
    }

    document.addEventListener("mousedown", closeOnOutsidePointer);
    return () =>
      document.removeEventListener("mousedown", closeOnOutsidePointer);
  }, []);

  return (
    <div className={`custom-select${open ? " open" : ""}`} ref={containerRef}>
      <button
        className="custom-select-trigger"
        type="button"
        aria-label={ariaLabel}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={listboxId}
        disabled={disabled}
        onClick={() => setOpen((current) => !current)}
      >
        <span>{selected?.label ?? placeholder}</span>
        <span className="custom-select-chevron" aria-hidden="true">
          ▾
        </span>
      </button>
      {open && !disabled && (
        <div
          className="custom-select-menu"
          id={listboxId}
          role="listbox"
          aria-label={ariaLabel}
        >
          {options.map((option) => (
            <button
              className={`custom-select-option ${option.value === value ? "selected" : ""}`}
              type="button"
              role="option"
              aria-selected={option.value === value}
              key={option.value}
              onClick={() => {
                onChange(option.value);
                setOpen(false);
              }}
            >
              {option.label}
            </button>
          ))}
          {options.length === 0 && (
            <span className="custom-select-empty">Нет доступных вариантов</span>
          )}
        </div>
      )}
    </div>
  );
}
