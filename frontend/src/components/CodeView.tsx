import { useEffect, useRef } from "react";

export type Tone = "critical" | "high" | "medium" | "low" | "done";

export interface Mark {
  label: string;
  tone: Tone;
}

/** Source code with line numbers; marked lines are tinted and tagged. */
export function CodeView(props: {
  text: string;
  marks: Record<number, Mark>;
  focusLine?: number | null;
  label: string;
}) {
  const lines = props.text.replace(/\n$/, "").split("\n");
  const refs = useRef<Record<number, HTMLDivElement | null>>({});

  useEffect(() => {
    if (props.focusLine) {
      refs.current[props.focusLine]?.scrollIntoView({ block: "nearest", behavior: "smooth" });
    }
  }, [props.focusLine, props.text]);

  return (
    <div className="code" role="region" aria-label={props.label} tabIndex={0}>
      {lines.map((line, index) => {
        const number = index + 1;
        const mark = props.marks[number];
        return (
          <div
            key={number}
            ref={(el) => {
              refs.current[number] = el;
            }}
            className={`cl${mark ? ` mark-${mark.tone}` : ""}${props.focusLine === number ? " focus" : ""}`}
          >
            <span className="ln" aria-hidden="true">{number}</span>
            <code>{line || " "}</code>
            {mark && <span className="tag">{mark.label}</span>}
          </div>
        );
      })}
    </div>
  );
}
