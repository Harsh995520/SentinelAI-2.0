import React from "react";
import { cn } from "@/lib/utils";

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: "primary" | "secondary" | "outline" | "danger" | "ghost";
  size?: "sm" | "md" | "lg";
}

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant = "primary", size = "md", ...props }, ref) => {
    const variants = {
      primary: "bg-emerald-600 hover:bg-emerald-500 text-white border border-emerald-500/40 shadow-sm shadow-emerald-950/50",
      secondary: "bg-soc-cardHover hover:bg-slate-700/70 text-soc-text border border-soc-borderBright",
      outline: "bg-transparent hover:bg-soc-cardHover text-soc-text border border-soc-borderBright",
      danger: "bg-red-600/90 hover:bg-red-500 text-white border border-red-500/40",
      ghost: "bg-transparent hover:bg-soc-cardHover text-soc-muted hover:text-soc-text",
    };
    const sizes = {
      sm: "px-2.5 py-1.5 text-xs gap-1.5",
      md: "px-3.5 py-2 text-sm gap-2",
      lg: "px-5 py-2.5 text-sm gap-2",
    };
    return (
      <button
        ref={ref}
        className={cn(
          "inline-flex items-center justify-center rounded-lg font-medium transition-colors duration-150 disabled:opacity-50 disabled:cursor-not-allowed focus:outline-none focus:ring-2 focus:ring-emerald-500/40",
          variants[variant],
          sizes[size],
          className,
        )}
        {...props}
      />
    );
  },
);
Button.displayName = "Button";

export const Card: React.FC<React.HTMLAttributes<HTMLDivElement>> = ({ className, ...props }) => (
  <div
    className={cn(
      "rounded-xl border border-soc-border bg-soc-card/90 backdrop-blur-sm shadow-lg shadow-black/20",
      className,
    )}
    {...props}
  />
);

export const CardHeader: React.FC<React.HTMLAttributes<HTMLDivElement>> = ({ className, ...props }) => (
  <div className={cn("px-5 py-4 border-b border-soc-border/80 flex items-center justify-between gap-3", className)} {...props} />
);

export const CardTitle: React.FC<React.HTMLAttributes<HTMLHeadingElement>> = ({ className, ...props }) => (
  <h3 className={cn("text-sm font-semibold tracking-wide text-soc-text", className)} {...props} />
);

export const CardContent: React.FC<React.HTMLAttributes<HTMLDivElement>> = ({ className, ...props }) => (
  <div className={cn("p-5", className)} {...props} />
);

export const Input = React.forwardRef<HTMLInputElement, React.InputHTMLAttributes<HTMLInputElement>>(
  ({ className, ...props }, ref) => (
    <input
      ref={ref}
      className={cn(
        "w-full rounded-lg border border-soc-borderBright bg-soc-surface px-3 py-2 text-sm text-soc-text placeholder:text-soc-subtle focus:outline-none focus:ring-2 focus:ring-emerald-500/40 focus:border-emerald-500/60 transition",
        className,
      )}
      {...props}
    />
  ),
);
Input.displayName = "Input";

export const Textarea = React.forwardRef<HTMLTextAreaElement, React.TextareaHTMLAttributes<HTMLTextAreaElement>>(
  ({ className, ...props }, ref) => (
    <textarea
      ref={ref}
      className={cn(
        "w-full rounded-lg border border-soc-borderBright bg-soc-surface px-3 py-2 text-sm text-soc-text placeholder:text-soc-subtle focus:outline-none focus:ring-2 focus:ring-emerald-500/40 focus:border-emerald-500/60 transition",
        className,
      )}
      {...props}
    />
  ),
);
Textarea.displayName = "Textarea";

export const Select = React.forwardRef<HTMLSelectElement, React.SelectHTMLAttributes<HTMLSelectElement>>(
  ({ className, ...props }, ref) => (
    <select
      ref={ref}
      className={cn(
        "rounded-lg border border-soc-borderBright bg-soc-surface px-3 py-2 text-sm text-soc-text focus:outline-none focus:ring-2 focus:ring-emerald-500/40 focus:border-emerald-500/60 transition",
        className,
      )}
      {...props}
    />
  ),
);
Select.displayName = "Select";

export const Badge: React.FC<React.HTMLAttributes<HTMLSpanElement> & { tone?: "default" | "green" | "blue" | "yellow" | "orange" | "red" }> = ({
  className,
  tone = "default",
  ...props
}) => {
  const tones = {
    default: "bg-slate-800 text-slate-300 border-slate-700",
    green: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
    blue: "bg-sky-500/15 text-sky-300 border-sky-500/30",
    yellow: "bg-yellow-500/15 text-yellow-300 border-yellow-500/30",
    orange: "bg-orange-500/15 text-orange-300 border-orange-500/30",
    red: "bg-red-500/15 text-red-300 border-red-500/30",
  };
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-medium uppercase tracking-wider",
        tones[tone],
        className,
      )}
      {...props}
    />
  );
};
