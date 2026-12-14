'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { useEffect, useState } from 'react';
import {
  Activity,
  Bot,
  Cpu,
  FolderSearch,
  Globe,
  type LucideIcon,
  Menu,
  Network,
  Search,
  ShieldCheck,
  Sliders,
  Terminal,
  X,
} from 'lucide-react';
import { apiFetch, type HealthResponse } from '../lib/api';

interface NavItem {
  href: string;
  label: string;
  icon: LucideIcon;
}

const NAV_ITEMS: NavItem[] = [
  { href: '/', label: 'Overview', icon: Activity },
  { href: '/detective', label: 'Detective Mode', icon: FolderSearch },
  { href: '/jarvis', label: 'J.A.R.V.I.S. Core', icon: Cpu },
  { href: '/crawls', label: 'Crawls & Telemetry', icon: Terminal },
  { href: '/research', label: 'Research & Schedules', icon: Bot },
  { href: '/search', label: 'Hybrid Search', icon: Search },
  { href: '/graph', label: 'Knowledge Graph', icon: Network },
  { href: '/settings', label: 'Workspaces & Security', icon: Sliders },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [apiOffline, setApiOffline] = useState(false);

  useEffect(() => {
    let active = true;
    const checkHealth = async () => {
      try {
        const res = await apiFetch<HealthResponse>('/health');
        if (active) {
          setHealth(res);
          setApiOffline(false);
        }
      } catch {
        if (active) {
          setApiOffline(true);
        }
      }
    };
    checkHealth();
    const timer = setInterval(checkHealth, 15000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, []);

  useEffect(() => {
    setMobileMenuOpen(false);
  }, [pathname]);

  return (
    <div className="flex min-h-screen bg-[#141415] text-[#ededed]">
      <a href="#main-content" className="skip-link visually-hidden">
        Skip to main content
      </a>

      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex w-64 shrink-0 border-r border-[#ededed]/[0.08] bg-[#0f0f10] flex-col justify-between p-4">
        <div>
          <div className="flex items-center gap-3 px-2 py-3 mb-6 border-b border-[#ededed]/[0.08]">
            <div className="h-8 w-8 rounded-lg bg-[#232325] border border-[#ededed]/[0.1] flex items-center justify-center">
              <Globe className="h-4 w-4 text-[#ededed]" strokeWidth={1.5} aria-hidden="true" />
            </div>
            <div>
              <Link href="/" className="font-medium text-base tracking-tight text-[#ededed] block leading-none">
                CrawlMind
              </Link>
              <span className="text-xs font-mono text-[#85858b] mt-1 block">
                {health ? `v${health.version}` : 'v1.1.0'}
              </span>
            </div>
          </div>

          <nav aria-label="Primary" className="space-y-1">
            {NAV_ITEMS.map((item) => {
              const isCurrent = pathname === item.href;
              const Icon = item.icon;
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  aria-current={isCurrent ? 'page' : undefined}
                  className={`flex items-center gap-2.5 h-9 px-3 rounded-lg text-sm transition-colors duration-150 ${
                    isCurrent
                      ? 'bg-[#232325] text-[#ededed] font-medium border border-[#ededed]/[0.08]'
                      : 'text-[#a1a1a6] hover:text-[#ededed] hover:bg-[#19191b]'
                  }`}
                >
                  <span className="w-5 flex items-center justify-center shrink-0">
                    <Icon
                      className={`h-4 w-4 ${isCurrent ? 'text-[#3b82f6]' : 'text-[#85858b]'}`}
                      strokeWidth={1.5}
                      aria-hidden="true"
                    />
                  </span>
                  <span>{item.label}</span>
                </Link>
              );
            })}
          </nav>
        </div>

        <div className="p-3 rounded-xl bg-[#19191b] border border-[#ededed]/[0.08] text-xs space-y-1.5">
          <div className="flex items-center gap-2 text-[#ededed]">
            <ShieldCheck
              className={`h-4 w-4 ${health?.ssrf_guard === false ? 'text-[#e5a04d]' : 'text-[#4cc38a]'}`}
              strokeWidth={1.5}
              aria-hidden="true"
            />
            <span className="font-medium">
              {health?.ssrf_guard === false ? 'Network Safety: Relaxed' : 'Safety Guard Active'}
            </span>
          </div>
          <p className="text-[#85858b] leading-relaxed">
            Keeps every crawl and OSINT check strictly on the public web—blocking private local networks and cloud metadata IPs.
          </p>
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-14 border-b border-[#ededed]/[0.08] bg-[#0f0f10] px-4 lg:px-8 flex items-center justify-between gap-4 sticky top-0 z-20">
          <div className="flex items-center gap-3">
            <button
              type="button"
              className="lg:hidden p-2 rounded-lg bg-[#232325] border border-[#ededed]/[0.08] text-[#ededed]"
              aria-expanded={mobileMenuOpen}
              aria-controls="mobile-nav"
              aria-label="Toggle navigation menu"
              onClick={() => setMobileMenuOpen((prev) => !prev)}
            >
              {mobileMenuOpen ? (
                <X className="h-4 w-4" strokeWidth={1.5} aria-hidden="true" />
              ) : (
                <Menu className="h-4 w-4" strokeWidth={1.5} aria-hidden="true" />
              )}
            </button>

            <div className="flex items-center gap-4 text-xs">
              <div className="flex items-center gap-2">
                <span
                  className={`h-2 w-2 rounded-full ${
                    apiOffline ? 'bg-[#e5484d]' : health ? 'bg-[#4cc38a]' : 'bg-[#85858b]'
                  }`}
                  aria-hidden="true"
                />
                <span className="text-[#a1a1a6]">API:</span>
                <span className="font-mono text-[#ededed]">
                  {apiOffline ? 'Offline' : health ? `Operational (${health.environment})` : 'Checking'}
                </span>
              </div>

              {health?.hydradb && (
                <div className="hidden md:flex items-center gap-2 pl-4 border-l border-[#ededed]/[0.08]">
                  <span
                    className={`h-2 w-2 rounded-full ${
                      health.hydradb.reachable
                        ? 'bg-[#4cc38a]'
                        : health.hydradb.enabled
                        ? 'bg-[#e5a04d]'
                        : 'bg-[#3b82f6]'
                    }`}
                    aria-hidden="true"
                  />
                  <span className="text-[#a1a1a6]">Graph:</span>
                  <span className="font-mono text-[#ededed]">
                    {health.hydradb.reachable
                      ? 'HydraDB'
                      : health.hydradb.enabled
                      ? 'HydraDB (fallback)'
                      : 'Local NetworkX'}
                  </span>
                </div>
              )}
            </div>
          </div>

          <div className="flex items-center gap-3">
            <a
              href="/docs"
              target="_blank"
              rel="noreferrer"
              className="text-xs font-mono px-2.5 py-1.5 rounded-md bg-[#232325] border border-[#ededed]/[0.08] text-[#a1a1a6] hover:text-[#ededed] transition-colors"
            >
              OpenAPI Docs
            </a>
            <a
              href="https://github.com/Premchandyadav369/CrawlMind"
              target="_blank"
              rel="noreferrer"
              className="hidden sm:inline-block text-xs font-mono px-2.5 py-1.5 rounded-md bg-[#232325] border border-[#ededed]/[0.08] text-[#a1a1a6] hover:text-[#ededed] transition-colors"
            >
              GitHub
            </a>
          </div>
        </header>

        {/* Mobile Nav Drawer */}
        {mobileMenuOpen && (
          <nav
            id="mobile-nav"
            aria-label="Mobile"
            className="lg:hidden border-b border-[#ededed]/[0.08] bg-[#0f0f10] p-4 space-y-1"
          >
            {NAV_ITEMS.map((item) => {
              const isCurrent = pathname === item.href;
              const Icon = item.icon;
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  aria-current={isCurrent ? 'page' : undefined}
                  className={`flex items-center gap-2.5 h-10 px-3 rounded-lg text-sm ${
                    isCurrent
                      ? 'bg-[#232325] text-[#ededed] font-medium'
                      : 'text-[#a1a1a6] hover:text-[#ededed]'
                  }`}
                >
                  <Icon className="h-4 w-4 text-[#85858b]" strokeWidth={1.5} aria-hidden="true" />
                  <span>{item.label}</span>
                </Link>
              );
            })}
          </nav>
        )}

        <main id="main-content" tabIndex={-1} className="flex-1 p-6 lg:p-8 max-w-[1440px] w-full mx-auto">
          {children}
        </main>
      </div>
    </div>
  );
}
