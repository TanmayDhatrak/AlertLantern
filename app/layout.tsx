import type { Metadata } from "next";
import "./theme.css";

export const metadata: Metadata = {
  title: "AlertLantern | Security Operations",
  description: "Evidence-led security operations. Investigate events, correlate threats, and measure detection performance.",
  icons: {
    icon: "/alertlantern.svg",
    shortcut: "/alertlantern.svg",
  },
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body className="antialiased">{children}</body>
    </html>
  );
}
