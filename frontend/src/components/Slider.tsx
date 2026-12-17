import { useId } from "react";

/** A labelled range input with its current value shown next to the label. */
export function Slider(props: {
  label: string;
  value: number;
  min: number;
  max: number;
  step?: number;
  format?: (value: number) => string;
  disabled?: boolean;
  hint?: string;
  onChange: (value: number) => void;
}) {
  const id = useId();
  return (
    <div className={`slider${props.disabled ? " is-disabled" : ""}`}>
      <label htmlFor={id}>{props.label}</label>
      <div className="slider-row">
        <input
          id={id}
          type="range"
          min={props.min}
          max={props.max}
          step={props.step ?? 1}
          value={props.value}
          disabled={props.disabled}
          onChange={(event) => props.onChange(Number(event.target.value))}
        />
        <output htmlFor={id}>{props.format ? props.format(props.value) : props.value}</output>
      </div>
      {props.hint && <small>{props.hint}</small>}
    </div>
  );
}
