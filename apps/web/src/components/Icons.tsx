import type { SVGProps } from "react";

export type IconProps = SVGProps<SVGSVGElement>;

const BASE_PROPS: IconProps = {
  viewBox: "0 0 24 24",
  fill: "none",
  stroke: "currentColor",
  strokeWidth: 1.5,
  strokeLinecap: "round",
  strokeLinejoin: "round",
  "aria-hidden": true,
};

export function ShieldIcon({ className = "h-4 w-4", ...props }: IconProps) {
  return (
    <svg {...BASE_PROPS} className={className} {...props}>
      <path d="M12 3l7 3v5c0 5-3.2 8.7-7 10-3.8-1.3-7-5-7-10V6l7-3z" />
      <path d="M9.5 12l1.8 1.8 3.5-3.6" />
    </svg>
  );
}

export function LockIcon({ className = "h-4 w-4", ...props }: IconProps) {
  return (
    <svg {...BASE_PROPS} className={className} {...props}>
      <rect x="4" y="11" width="16" height="10" rx="2" />
      <path d="M8 11V7a4 4 0 0 1 8 0v4" />
    </svg>
  );
}

export function ScanIcon({ className = "h-4 w-4", ...props }: IconProps) {
  return (
    <svg {...BASE_PROPS} className={className} {...props}>
      <path d="M4 8V6a2 2 0 0 1 2-2h2" />
      <path d="M16 4h2a2 2 0 0 1 2 2v2" />
      <path d="M20 16v2a2 2 0 0 1-2 2h-2" />
      <path d="M8 20H6a2 2 0 0 1-2-2v-2" />
      <path d="M7 12h10" />
    </svg>
  );
}

export function TerminalIcon({ className = "h-4 w-4", ...props }: IconProps) {
  return (
    <svg {...BASE_PROPS} className={className} {...props}>
      <rect x="3" y="4" width="18" height="16" rx="2" />
      <path d="M7 9l3 3-3 3" />
      <path d="M12 15h5" />
    </svg>
  );
}

export function ArrowUpRightIcon({ className = "h-3.5 w-3.5", ...props }: IconProps) {
  return (
    <svg {...BASE_PROPS} className={className} {...props}>
      <path d="M7 17L17 7" />
      <path d="M8 7h9v9" />
    </svg>
  );
}

export function AlertTriangleIcon({ className = "h-4 w-4", ...props }: IconProps) {
  return (
    <svg {...BASE_PROPS} className={className} {...props}>
      <path d="M10.3 3.9L2.5 17.5A1.8 1.8 0 0 0 4.1 20h15.8a1.8 1.8 0 0 0 1.6-2.5L13.7 3.9a2 2 0 0 0-3.4 0z" />
      <path d="M12 9v4" />
      <path d="M12 17h.01" />
    </svg>
  );
}

export function CheckIcon({ className = "h-3.5 w-3.5", ...props }: IconProps) {
  return (
    <svg {...BASE_PROPS} className={className} {...props}>
      <path d="M5 12.5l4.2 4.2L19 7" />
    </svg>
  );
}

export function XIcon({ className = "h-3.5 w-3.5", ...props }: IconProps) {
  return (
    <svg {...BASE_PROPS} className={className} {...props}>
      <path d="M6 6l12 12" />
      <path d="M18 6L6 18" />
    </svg>
  );
}

export function RefreshIcon({ className = "h-3.5 w-3.5", ...props }: IconProps) {
  return (
    <svg {...BASE_PROPS} className={className} {...props}>
      <path d="M20 11a8.1 8.1 0 0 0-15.5-2M4 5v4h4" />
      <path d="M4 13a8.1 8.1 0 0 0 15.5 2M20 19v-4h-4" />
    </svg>
  );
}

export function KeyIcon({ className = "h-4 w-4", ...props }: IconProps) {
  return (
    <svg {...BASE_PROPS} className={className} {...props}>
      <circle cx="8" cy="14" r="4" />
      <path d="M11 11l9-9" />
      <path d="M17 5l2 2" />
      <path d="M14.5 7.5l2 2" />
    </svg>
  );
}

export function WalletIcon({ className = "h-4 w-4", ...props }: IconProps) {
  return (
    <svg {...BASE_PROPS} className={className} {...props}>
      <path d="M4 7a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V7z" />
      <path d="M16 12h4" />
      <circle cx="16" cy="12" r="0.5" fill="currentColor" />
    </svg>
  );
}

export function CopyIcon({ className = "h-3.5 w-3.5", ...props }: IconProps) {
  return (
    <svg {...BASE_PROPS} className={className} {...props}>
      <rect x="9" y="9" width="11" height="11" rx="2" />
      <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
    </svg>
  );
}

export function ChevronDownIcon({ className = "h-3.5 w-3.5", ...props }: IconProps) {
  return (
    <svg {...BASE_PROPS} className={className} {...props}>
      <path d="M6 9l6 6 6-6" />
    </svg>
  );
}
