import type { AccessWeekday } from "./app-model";
import { ACCESS_WEEKDAY_OPTIONS } from "./access-policy-options";

interface AccessPolicyEditorProps {
  timezone: string;
  startHour: number;
  endHour: number;
  allowedWeekdays: AccessWeekday[];
  sessionTtlSeconds: number;
  showSessionTtl?: boolean;
  disabled?: boolean;
  onTimezoneChange: (value: string) => void;
  onStartHourChange: (value: number) => void;
  onEndHourChange: (value: number) => void;
  onAllowedWeekdaysChange: (value: AccessWeekday[]) => void;
  onSessionTtlSecondsChange: (value: number) => void;
  onFullDayAccess: () => void;
}

export function AccessPolicyEditor({
  timezone,
  startHour,
  endHour,
  allowedWeekdays,
  sessionTtlSeconds,
  showSessionTtl = true,
  disabled = false,
  onTimezoneChange,
  onStartHourChange,
  onEndHourChange,
  onAllowedWeekdaysChange,
  onSessionTtlSecondsChange,
  onFullDayAccess,
}: AccessPolicyEditorProps) {
  const isFullDayAccess =
    startHour === 0 &&
    endHour === 24 &&
    ACCESS_WEEKDAY_OPTIONS.every((option) =>
      allowedWeekdays.includes(option.value),
    );

  return (
    <fieldset className="access-policy-fields">
      <legend>Условия доступа</legend>
      <label>
        Часовой пояс
        <input
          type="text"
          value={timezone}
          onChange={(event) => onTimezoneChange(event.target.value)}
          placeholder="Europe/Moscow"
          disabled={disabled}
          required
        />
      </label>
      <label>
        Доступ с, час
        <input
          type="number"
          min={0}
          max={23}
          value={startHour}
          onChange={(event) => onStartHourChange(Number(event.target.value))}
          disabled={disabled}
          required
        />
      </label>
      <label>
        Доступ до, час (24 — конец суток)
        <input
          type="number"
          min={1}
          max={24}
          value={endHour}
          onChange={(event) => onEndHourChange(Number(event.target.value))}
          disabled={disabled}
          required
        />
      </label>
      <div className="access-policy-preset">
        <button
          type="button"
          className="secondary"
          disabled={disabled || isFullDayAccess}
          onClick={onFullDayAccess}
        >
          {isFullDayAccess
            ? "Круглосуточный доступ установлен"
            : "Установить круглосуточный доступ"}
        </button>
        <small>Интервал 0–24, каждый день недели</small>
      </div>
      {showSessionTtl && (
        <label>
          TTL сессии, сек.
          <input
            type="number"
            min={60}
            max={3600}
            value={sessionTtlSeconds}
            onChange={(event) =>
              onSessionTtlSecondsChange(Number(event.target.value))
            }
            disabled={disabled}
            required
          />
        </label>
      )}
      <div className="access-policy-weekdays">
        <span>Разрешённые дни</span>
        <div className="weekday-options">
          {ACCESS_WEEKDAY_OPTIONS.map((option) => (
            <label key={option.value}>
              <input
                type="checkbox"
                checked={allowedWeekdays.includes(option.value)}
                onChange={() =>
                  onAllowedWeekdaysChange(
                    allowedWeekdays.includes(option.value)
                      ? allowedWeekdays.filter((item) => item !== option.value)
                      : [...allowedWeekdays, option.value],
                  )
                }
                disabled={disabled}
              />
              {option.label}
            </label>
          ))}
        </div>
      </div>
    </fieldset>
  );
}
