import type { Metadata } from "next";
import type { ReactNode } from "react";
import "./globals.css";

export const metadata: Metadata = {
  title: "SealTriage — Post-Quantum Zero-Day Triage & Bounded Bounty Agent",
  description:
    "Autonomous post-quantum zero-day triage, @qorechain/mcp PQC auditing, and bounded on-chain bounty settlement on QoreChain Diana.",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-[#06080d] text-slate-100 antialiased selection:bg-cyan-500/30 selection:text-cyan-100">
        {children}
      </body>
    </html>
  );
}
