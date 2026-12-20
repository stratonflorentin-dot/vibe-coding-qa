import {
  Boxes,
  ClipboardCheck,
  FileBarChart2,
  FileClock,
  FolderGit2,
  Gauge,
  GitBranchPlus,
  Layers3,
  PackageSearch,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  TestTube2,
  UsersRound,
  Wrench,
  type LucideIcon,
} from "lucide-react";

export interface NavItem {
  to: string;
  label: string;
  icon: LucideIcon;
  end?: boolean;
  description: string;
  available?: boolean;
}

export interface NavGroup {
  label: string;
  items: NavItem[];
}

/** Navigation names map only to routes backed by working product capabilities. */
export const NAV_GROUPS: NavGroup[] = [
  {
    label: "Workspace",
    items: [
      { to: "/", label: "Overview", icon: Gauge, end: true, description: "Project health, quality history and recent activity." },
      { to: "/repositories", label: "Projects", icon: FolderGit2, description: "Connect and inspect repositories available to this dashboard." },
    ],
  },
  {
    label: "Quality assurance",
    items: [
      { to: "/scans", label: "Quality checks", icon: ClipboardCheck, description: "Browse scans that the deterministic engine has executed." },
      { to: "/findings", label: "Findings", icon: ShieldAlert, description: "Review real scanner findings and their source evidence." },
      { to: "/security", label: "Security analysis", icon: ShieldCheck, description: "Manage authorized target assessments through Security Lab." },
      { to: "/reality-tests", label: "Reality tests", icon: TestTube2, description: "Browser scenario execution is under development.", available: false },
      { to: "/architecture", label: "Architecture", icon: Boxes, description: "Inspect architecture derived from static analysis." },
      { to: "/dependencies", label: "Dependencies", icon: PackageSearch, description: "Inspect detected packages and recorded advisories." },
      { to: "/reports", label: "Reports", icon: FileBarChart2, description: "Review and print reports backed by saved assessments." },
    ],
  },
  {
    label: "Intelligence",
    items: [
      { to: "/assistant", label: "AI diagnosis", icon: Sparkles, description: "Ask evidence-grounded questions about a project or finding." },
      { to: "/remediations", label: "Repairs", icon: Wrench, description: "Review proposals and use the approval and rollback workflow." },
      { to: "/intelligence", label: "Vibe Intelligence", icon: Layers3, description: "Inspect persisted intelligence tasks and execution evidence." },
    ],
  },
  {
    label: "Delivery",
    items: [
      { to: "/releases", label: "Releases", icon: GitBranchPlus, description: "Release management is not implemented yet.", available: false },
      { to: "/scans", label: "Verification history", icon: FileClock, description: "Review recorded scan and test-execution history." },
    ],
  },
  {
    label: "Administration",
    items: [
      { to: "/settings", label: "Settings", icon: Settings, description: "Configure scans, AI providers and safety controls." },
      { to: "/team", label: "Account and security", icon: UsersRound, description: "Manage accounts, roles and access when enabled." },
    ],
  },
];

export const SETTINGS_ITEM: NavItem = NAV_GROUPS[4].items[0];
