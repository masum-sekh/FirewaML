import React from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import {
  ChevronRight,
  Info,
  Menu,
  Radio,
  Search,
  Settings,
  ShieldCheck,
  User,
} from 'lucide-react';
import { Button } from '@/src/components/ui/button';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/src/components/ui/primitives';
import { NotificationPanel } from '@/src/components/shared/NotificationPanel';
import { ThemeToggle } from '@/src/components/shared/ThemeToggle';
import { useGatewayStatus } from '@/src/hooks/useGatewayQueries';
import { getNavItemByPath } from './navigation';

interface TopbarProps {
  onOpenMobileNav: () => void;
  onOpenSearch: () => void;
}

export function Topbar({ onOpenMobileNav, onOpenSearch }: TopbarProps) {
  const location = useLocation();
  const navigate = useNavigate();
  const activeNav = getNavItemByPath(location.pathname);
  const { data: gatewayStatus } = useGatewayStatus();

  return (
    <header className="sticky top-0 z-30 flex h-16 items-center justify-between gap-4 border-b border-border ethereal-glass px-4 lg:px-6">
      {/* Left: Mobile Trigger + Breadcrumbs */}
      <div className="flex items-center gap-3 min-w-0">
        <Button
          variant="outline"
          size="icon"
          onClick={onOpenMobileNav}
          className="lg:hidden"
          aria-label="Open navigation menu"
        >
          <Menu className="h-5 w-5" />
        </Button>

        <nav aria-label="Breadcrumb" className="flex items-center gap-1.5 text-sm min-w-0">
          <span className="hidden sm:inline text-muted-foreground whitespace-nowrap">
            {activeNav.group}
          </span>
          <ChevronRight className="hidden sm:inline h-3.5 w-3.5 text-muted-foreground/70 shrink-0" aria-hidden="true" />
          <span className="font-semibold text-foreground truncate">{activeNav.label}</span>
        </nav>
      </div>

      {/* Right: Global Search, Gateway Status link to Information, Notifications, Theme, Profile */}
      <div className="flex items-center gap-2 sm:gap-2.5 shrink-0">
        <button
          type="button"
          onClick={onOpenSearch}
          className="flex h-9 items-center gap-2.5 rounded-xl neu-inset-sm px-3.5 text-xs text-muted-foreground transition-colors hover:text-foreground cursor-pointer sm:w-56 md:w-64"
          aria-label="Open global search"
        >
          <Search className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span className="hidden sm:inline flex-1 text-left truncate">Search logs, threats, policies...</span>
          <kbd className="hidden md:inline-flex items-center rounded-md neu-raised-sm px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
            ⌘K
          </kbd>
        </button>

        {/* Gateway Status button routes cleanly to dedicated Information section */}
        <Button
          variant="outline"
          size="sm"
          onClick={() => navigate('/information')}
          className="hidden md:inline-flex h-9 gap-2 px-3 text-xs font-medium"
          aria-label="View gateway status and system information"
        >
          <Radio className="h-3.5 w-3.5 text-primary" aria-hidden="true" />
          <span>
  {gatewayStatus?.status === 'healthy' ? 'Gateway Live' : 'Gateway Unavailable'}
</span>
        </Button>

        <NotificationPanel />
        <ThemeToggle />

        {/* Profile Menu */}
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button
              variant="outline"
              size="sm"
              className="h-9 gap-2 px-2.5 text-xs font-medium"
              aria-label="Operator profile menu"
            >
              <span className="flex h-6 w-6 items-center justify-center rounded-lg bg-primary text-primary-foreground font-display text-[11px] font-bold">
                SO
              </span>
              <span className="hidden xl:inline text-foreground">SecOps</span>
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-56">
            <DropdownMenuLabel>
              <p className="text-sm font-medium text-foreground">Security Operator</p>
              <p className="text-xs font-normal text-muted-foreground">Local Console Session</p>
            </DropdownMenuLabel>
            <DropdownMenuSeparator />
            <DropdownMenuItem onClick={() => navigate('/inspector')}>
              <ShieldCheck className="h-4 w-4 text-muted-foreground" />
              <span>Prompt Inspector</span>
            </DropdownMenuItem>
            <DropdownMenuItem onClick={() => navigate('/information')}>
              <Info className="h-4 w-4 text-muted-foreground" />
              <span>System Information</span>
            </DropdownMenuItem>
            <DropdownMenuItem onClick={() => navigate('/settings')}>
              <Settings className="h-4 w-4 text-muted-foreground" />
              <span>Preferences</span>
            </DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem onClick={() => navigate('/providers')}>
              <User className="h-4 w-4 text-muted-foreground" />
              <span>Model Providers</span>
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </div>
    </header>
  );
}
