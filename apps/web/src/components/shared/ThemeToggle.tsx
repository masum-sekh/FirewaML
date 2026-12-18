import React from 'react';
import { Monitor, Moon, Sun } from 'lucide-react';
import { Button } from '@/src/components/ui/button';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/src/components/ui/primitives';
import { useTheme } from '@/src/contexts/ThemeContext';
import type { ThemePreference } from '@/src/types/security';

export function ThemeToggle() {
  const { theme, resolvedTheme, setTheme } = useTheme();

  const options: Array<{ value: ThemePreference; label: string; Icon: React.ComponentType<{ className?: string }> }> = [
    { value: 'light', label: 'Light Neumorphism', Icon: Sun },
    { value: 'dark', label: 'Dark Neumorphism', Icon: Moon },
    { value: 'system', label: 'System Preference', Icon: Monitor },
  ];

  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button
          variant="outline"
          size="icon"
          aria-label={`Switch theme (current: ${theme})`}
          title="Switch theme"
        >
          {resolvedTheme === 'dark' ? (
            <Moon className="h-4 w-4 text-foreground" />
          ) : (
            <Sun className="h-4 w-4 text-foreground" />
          )}
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-52">
        <DropdownMenuLabel>Appearance</DropdownMenuLabel>
        <DropdownMenuSeparator />
        {options.map(({ value, label, Icon }) => {
          const active = theme === value;
          return (
            <DropdownMenuItem
              key={value}
              onClick={() => setTheme(value)}
              className={active ? 'bg-accent font-medium text-foreground' : undefined}
            >
              <Icon className="h-4 w-4 text-muted-foreground" />
              <span className="flex-1">{label}</span>
              {active && <span className="text-[11px] font-medium text-[var(--accent-text)]">Active</span>}
            </DropdownMenuItem>
          );
        })}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
