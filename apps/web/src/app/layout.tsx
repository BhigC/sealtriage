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
    <html lang="en">
      <body className="min-h-screen bg-white text-[#0A0E17] antialiased">
        {children}
      </body>
    </html>
  );
}
