import React from 'react';
import { useNavigate } from 'react-router-dom';
import { Bell, CheckCheck, X } from 'lucide-react';
import { Button } from '@/src/components/ui/button';
import { Popover, PopoverContent, PopoverTrigger } from '@/src/components/ui/primitives';
import { StatusBadge } from '@/src/components/shared/StatusBadge';
import { usePreferences } from '@/src/contexts/PreferencesContext';
import { formatRelativeTime } from '@/src/lib/utils';

export function NotificationPanel() {
  const navigate = useNavigate();
  const { notifications, unreadCount, markNotificationRead, markAllNotificationsRead, clearNotification } =
    usePreferences();

  return (
    <Popover>
      <PopoverTrigger asChild>
        <Button
          variant="outline"
          size="icon"
          className="relative"
          aria-label={`Security notifications (${unreadCount} unread)`}
          title="Notifications"
        >
          <Bell className="h-4 w-4 text-foreground" />
          {unreadCount > 0 && (
            <span className="absolute -right-1 -top-1 flex h-4 min-w-4 items-center justify-center rounded-full bg-primary px-1 font-mono text-[10px] font-bold text-primary-foreground tabular-nums shadow-sm">
              {unreadCount}
            </span>
          )}
        </Button>
      </PopoverTrigger>
      <PopoverContent align="end" className="w-[360px] p-0 overflow-hidden">
        <div className="flex items-center justify-between border-b border-border px-4 py-3">
          <div>
            <h3 className="text-sm font-semibold text-foreground">Security Alerts</h3>
            <p className="text-xs text-muted-foreground">Mock feed · {unreadCount} unread</p>
          </div>
          {unreadCount > 0 && (
            <Button variant="ghost" size="sm" onClick={markAllNotificationsRead} className="h-7 px-2 text-xs">
              <CheckCheck className="h-3.5 w-3.5" />
              Mark all read
            </Button>
          )}
        </div>

        <div className="max-h-80 overflow-y-auto divide-y divide-border">
          {notifications.length === 0 ? (
            <div className="px-4 py-8 text-center text-xs text-muted-foreground">
              All notifications cleared.
            </div>
          ) : (
            notifications.map((item) => (
              <div
                key={item.id}
                className={`group flex items-start gap-3 px-4 py-3 transition-colors hover:bg-accent/50 ${
                  !item.read ? 'bg-accent/30' : ''
                }`}
              >
                <button
                  type="button"
                  onClick={() => {
                    markNotificationRead(item.id);
                    navigate(item.targetRoute, {
                      state: item.relatedId ? { focusId: item.relatedId } : undefined,
                    });
                  }}
                  className="flex-1 text-left space-y-1 cursor-pointer"
                >
                  <div className="flex items-center justify-between gap-2">
                    <StatusBadge variant={item.severity} />
                    <span className="font-mono text-[11px] text-muted-foreground tabular-nums">
                      {formatRelativeTime(item.createdAt)}
                    </span>
                  </div>
                  <p className="text-xs font-medium text-foreground">{item.title}</p>
                  <p className="text-xs text-muted-foreground leading-relaxed">{item.message}</p>
                </button>
                <button
                  type="button"
                  onClick={() => clearNotification(item.id)}
                  className="rounded-lg p-1 text-muted-foreground opacity-60 hover:text-foreground hover:opacity-100 cursor-pointer"
                  aria-label="Dismiss notification"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
            ))
          )}
        </div>
      </PopoverContent>
    </Popover>
  );
}
