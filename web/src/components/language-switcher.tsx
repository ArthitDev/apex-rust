"use client";

import * as React from "react";

import { Languages } from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { DEFAULT_LOCALE, LOCALES, type Locale, locale, setLocale, t } from "@/i18n";
import { cn } from "@/lib/utils";

/**
 * Compact language selector backed by the shared i18n locale store.
 * Defers reading the client-detected locale until mount so static-export
 * prerendering stays hydration-safe.
 */
export function LanguageSwitcher({
  variant = "ghost",
  size = "sm",
  compact = false,
  className,
}: {
  variant?: "ghost" | "outline";
  size?: "sm" | "default";
  compact?: boolean;
  className?: string;
}) {
  const [mounted, setMounted] = React.useState(false);
  React.useEffect(() => setMounted(true), []);

  const activeLocale: Locale = mounted ? locale : DEFAULT_LOCALE;
  const activeLabel = LOCALES.find((item) => item.code === activeLocale)?.label ?? "English";

  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button
          type="button"
          variant={variant}
          size={size}
          className={cn("gap-1.5 text-muted-foreground hover:text-foreground", className)}
          aria-label={mounted ? t("Language") : "Language"}
        >
          <Languages className="size-4" />
          <span className={cn("font-medium text-xs", compact && "hidden sm:inline")}>{activeLabel}</span>
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="min-w-44">
        <DropdownMenuLabel className="text-muted-foreground text-xs">
          {mounted ? t("Language") : "Language"}
        </DropdownMenuLabel>
        <DropdownMenuSeparator />
        <DropdownMenuRadioGroup
          value={activeLocale}
          onValueChange={(value) => {
            if (value) setLocale(value as Locale);
          }}
        >
          {LOCALES.map((item) => (
            <DropdownMenuRadioItem key={item.code} value={item.code} lang={item.code}>
              {item.label}
            </DropdownMenuRadioItem>
          ))}
        </DropdownMenuRadioGroup>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
