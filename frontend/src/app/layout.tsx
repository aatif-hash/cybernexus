import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "CYBERNEXUS — Security Command Center",
  description: "Cybersecurity Intelligence & Cryptography Research Platform",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en">
      <body className="cx-grid antialiased">{children}</body>
    </html>
  );
}
