import * as React from "react";
import { useQuery } from "@tanstack/react-query";
import {
  ActivityIcon,
  BotIcon,
  Building2Icon,
  FolderIcon,
  HardDriveIcon,
  KeyRoundIcon,
  MoonIcon,
  NetworkIcon,
  SettingsIcon,
  ShieldAlertIcon,
  SunIcon,
} from "lucide-react";
import { useTheme } from "next-themes";
import {
  Command,
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
  CommandShortcut,
} from "@/components/ui/command";
import { api } from "@/lib/api";
import { useRouter } from "@/lib/router";

interface CommandPaletteProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  isAdmin: boolean;
}

export function CommandPalette({ open, onOpenChange, isAdmin }: CommandPaletteProps) {
  const { navigate } = useRouter();
  const { setTheme, resolvedTheme } = useTheme();

  const bucketsQuery = useQuery({
    queryKey: ["buckets"],
    queryFn: () => api.listBuckets(),
    enabled: open,
    staleTime: 15_000,
  });

  React.useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        onOpenChange(!open);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onOpenChange]);

  const go = (to: string) => {
    onOpenChange(false);
    navigate(to);
  };

  return (
    <CommandDialog
      open={open}
      onOpenChange={onOpenChange}
      title="PlaneFS Command Palette"
      description="Jump to any bucket, module, or action"
    >
      <Command>
        <CommandInput placeholder="Jump to buckets, Telegram engine, S3 keys, settings..." />
        <CommandList>
          <CommandEmpty>No matching views or buckets found.</CommandEmpty>
          <CommandGroup heading="Navigation">
            <CommandItem onSelect={() => go("/")}>
              <ActivityIcon />
              <span>Overview Dashboard</span>
              <CommandShortcut>G O</CommandShortcut>
            </CommandItem>
            <CommandItem onSelect={() => go("/buckets")}>
              <HardDriveIcon />
              <span>Buckets & Object Browser</span>
              <CommandShortcut>G B</CommandShortcut>
            </CommandItem>
            <CommandItem onSelect={() => go("/telegram")}>
              <BotIcon />
              <span>Telegram Storage Engine</span>
              <CommandShortcut>G T</CommandShortcut>
            </CommandItem>
            <CommandItem onSelect={() => go("/gateways")}>
              <NetworkIcon />
              <span>Protocol Gateways (FUSE, WebDAV, NFS, SMB, iSCSI)</span>
              <CommandShortcut>G G</CommandShortcut>
            </CommandItem>
            <CommandItem onSelect={() => go("/access")}>
              <KeyRoundIcon />
              <span>Access Keys & S3 Snippets</span>
              <CommandShortcut>G K</CommandShortcut>
            </CommandItem>
            <CommandItem onSelect={() => go("/organizations")}>
              <Building2Icon />
              <span>Organizations, Teams & RBAC</span>
            </CommandItem>
            {isAdmin && (
              <CommandItem onSelect={() => go("/admin")}>
                <ShieldAlertIcon />
                <span>Super Admin & Infrastructure</span>
              </CommandItem>
            )}
            <CommandItem onSelect={() => go("/settings")}>
              <SettingsIcon />
              <span>Account & Security Settings</span>
            </CommandItem>
          </CommandGroup>

          {(bucketsQuery.data?.buckets?.length ?? 0) > 0 && (
            <>
              <CommandSeparator />
              <CommandGroup heading="Buckets">
                {bucketsQuery.data!.buckets.map((b) => (
                  <CommandItem key={b.id} onSelect={() => go(`/buckets/${encodeURIComponent(b.name)}`)}>
                    <FolderIcon />
                    <span className="font-mono">{b.name}</span>
                    <CommandShortcut>{b.objectCount} objs</CommandShortcut>
                  </CommandItem>
                ))}
              </CommandGroup>
            </>
          )}

          <CommandSeparator />
          <CommandGroup heading="Preferences">
            <CommandItem
              onSelect={() => {
                setTheme(resolvedTheme === "dark" ? "light" : "dark");
                onOpenChange(false);
              }}
            >
              {resolvedTheme === "dark" ? <SunIcon /> : <MoonIcon />}
              <span>Switch to {resolvedTheme === "dark" ? "Light" : "Dark"} Theme</span>
            </CommandItem>
          </CommandGroup>
        </CommandList>
      </Command>
    </CommandDialog>
  );
}
