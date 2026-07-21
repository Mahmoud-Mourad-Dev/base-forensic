import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = { title: "Base Forensic — MEV Intelligence", description: "Live Base network MEV and arbitrage analytics" };

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="en"><body>{children}</body></html>;
}
