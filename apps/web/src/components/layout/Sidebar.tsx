import React from 'react';
import { NavLink } from 'react-router-dom';
import { PanelLeftClose, PanelLeftOpen, X } from 'lucide-react';
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/src/components/ui/primitives';
import { NAV_GROUPS, NAV_ITEMS } from './navigation';
import { cn } from '@/src/lib/utils';

interface SidebarProps {
  collapsed: boolean;
  onToggleCollapse: () => void;
  mobileOpen: boolean;
  onMobileClose: () => void;
}

function FirewaMLMark({ className }: { className?: string }) {
  return (
    <span
      className={cn(
        'flex h-8 w-8 shrink-0 items-center justify-center rounded-xl neu-raised-sm',
        className
      )}
      aria-hidden="true"
    >
      <svg
        viewBox="0 0 24 24"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        className="h-5 w-5"
      >
        <path
          d="M12 2.5L20 6.5V13C20 17.2 16.5 20.6 12 21.8C7.5 20.6 4 17.2 4 13V6.5L12 2.5Z"
          stroke="#18C971"
          strokeWidth="1.75"
          fill="rgba(24, 201, 113, 0.14)"
        />
        <path
          d="M12 6.8L16.2 9V12.8C16.2 15.2 14.4 17.1 12 17.9C9.6 17.1 7.8 15.2 7.8 12.8V9L12 6.8Z"
          stroke="#18C971"
          strokeWidth="1.35"
        />
        <circle cx="12" cy="12" r="1.8" fill="#18C971" />
      </svg>
    </span>
  );
}

export function Sidebar({ collapsed, onToggleCollapse, mobileOpen, onMobileClose }: SidebarProps) {
  const renderNavContent = (isCompact: boolean, isMobile = false) => (
    <div className="flex h-full flex-col bg-sidebar text-sidebar-foreground border-r border-sidebar-border">
      {/* Brand Row */}
      <div
        className={cn(
          'flex h-16 items-center border-b border-sidebar-border shrink-0',
          isCompact ? 'justify-center px-2' : 'justify-between px-4'
        )}
      >
        <NavLink
          to="/inspector"
          onClick={isMobile ? onMobileClose : undefined}
          className="flex items-center gap-2.5 min-w-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-xl"
          aria-label="FirewaML Prompt Inspector"
        >
          <FirewaMLMark />
          {!isCompact && (
            <span className="font-display text-base font-semibold tracking-tight text-foreground whitespace-nowrap">
              FirewaML
            </span>
          )}
        </NavLink>

        {isMobile ? (
          <button
            type="button"
            onClick={onMobileClose}
            className="rounded-xl p-1.5 text-muted-foreground hover:text-foreground neu-button cursor-pointer"
            aria-label="Close navigation menu"
          >
            <X className="h-4 w-4" />
          </button>
        ) : (
          !isCompact && (
            <button
              type="button"
              onClick={onToggleCollapse}
              className="rounded-xl p-1.5 text-muted-foreground neu-button cursor-pointer"
              aria-label="Collapse sidebar"
              title="Collapse sidebar"
            >
              <PanelLeftClose className="h-4 w-4" />
            </button>
          )
        )}
      </div>

      {/* Grouped Navigation */}
      <TooltipProvider delayDuration={120}>
        <nav aria-label="Primary navigation" className="flex-1 overflow-y-auto px-3 py-4 space-y-5">
          {NAV_GROUPS.map((group) => {
            const items = NAV_ITEMS.filter((item) => item.group === group);
            return (
              <div key={group} className="space-y-1.5">
                {!isCompact ? (
                  <p className="px-2.5 pb-1 text-[11px] font-medium text-muted-foreground">
                    {group}
                  </p>
                ) : (
                  <div className="mx-auto my-2 h-px w-6 bg-sidebar-border" aria-hidden="true" />
                )}

                {items.map((item) => {
                  const Icon = item.Icon;
                  const linkEl = (
                    <NavLink
                      key={item.path}
                      to={item.path}
                      onClick={isMobile ? onMobileClose : undefined}
                      className={({ isActive }) =>
                        cn(
                          'group relative flex items-center rounded-xl text-sm font-medium transition-all duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                          isCompact ? 'h-10 w-10 mx-auto justify-center' : 'gap-3 px-3 py-2.5',
                          isActive
                            ? 'neu-inset-sm text-[var(--accent-text)] font-semibold'
                            : 'text-muted-foreground hover:text-foreground hover:shadow-[var(--neu-raised-sm)]'
                        )
                      }
                    >
                      {({ isActive }) => (
                        <>
                          {isActive && (
                            <span
                              className={cn(
                                'absolute left-0 top-2.5 bottom-2.5 w-[3px] rounded-r-full bg-primary',
                                isCompact && '-left-1'
                              )}
                              aria-hidden="true"
                            />
                          )}
                          <Icon
                            className={cn(
                              'h-4 w-4 shrink-0 transition-colors',
                              isActive ? 'text-primary' : 'text-muted-foreground group-hover:text-foreground'
                            )}
                            aria-hidden="true"
                          />
                          {!isCompact && <span className="truncate">{item.label}</span>}
                        </>
                      )}
                    </NavLink>
                  );

                  if (!isCompact) return linkEl;

                  return (
                    <Tooltip key={item.path}>
                      <TooltipTrigger asChild>{linkEl}</TooltipTrigger>
                      <TooltipContent side="right">
                        <p className="font-medium">{item.label}</p>
                      </TooltipContent>
                    </Tooltip>
                  );
                })}
              </div>
            );
          })}
        </nav>
      </TooltipProvider>

      {/* Expand Control when collapsed */}
      {isCompact && !isMobile && (
        <div className="border-t border-sidebar-border p-2.5 flex justify-center">
          <TooltipProvider delayDuration={120}>
            <Tooltip>
              <TooltipTrigger asChild>
                <button
                  type="button"
                  onClick={onToggleCollapse}
                  className="flex h-9 w-9 items-center justify-center rounded-xl text-muted-foreground neu-button cursor-pointer"
                  aria-label="Expand sidebar"
                >
                  <PanelLeftOpen className="h-4 w-4" />
                </button>
              </TooltipTrigger>
              <TooltipContent side="right">Expand sidebar</TooltipContent>
            </Tooltip>
          </TooltipProvider>
        </div>
      )}
    </div>
  );

  return (
    <>
      {/* Desktop Sidebar */}
      <aside
        className={cn(
          'hidden lg:block shrink-0 transition-[width] duration-200 ease-out h-screen sticky top-0',
          collapsed ? 'w-[72px]' : 'w-[258px]'
        )}
      >
        {renderNavContent(collapsed, false)}
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-black/45 backdrop-blur-[2px]"
            onClick={onMobileClose}
            aria-hidden="true"
          />
          <aside className="relative z-10 w-[268px] max-w-[85vw] h-full shadow-[var(--shadow-popover)]">
            {renderNavContent(false, true)}
          </aside>
        </div>
      )}
    </>
  );
}
