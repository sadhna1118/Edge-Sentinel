import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "EdgeSentinel — Zero-Day Edge Behaviour Detection",
  description:
    "Behaviour-based zero-day detection and cryptographically reversible response for agentless edge devices.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-[#060e18] text-[#e8f1f8] antialiased">
        {children}
      </body>
    </html>
  );
}
