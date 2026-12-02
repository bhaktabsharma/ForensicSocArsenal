export type CategoryId =
  | 'overview' | 'file-hash' | 'disk' | 'memory' | 'network' | 'malware' | 'windows' | 'linux' | 'email'
  | 'mobile' | 'media' | 'soc' | 'threat-intel' | 'workspace' | 'reports' | 'settings';

/**
 * implemented  – works end to end for the documented formats.
 * partial      – works, but a documented part of the spec'd behaviour is not covered yet (see limitations).
 * planned      – not built yet; shown in the UI as "planned", never as a working tool.
 * unsupported  – cannot be done reliably in a static browser app; `note` says why.
 */
export type ToolStatus = 'implemented' | 'partial' | 'planned' | 'unsupported';

export interface CategoryDef {
  id: CategoryId;
  name: string;
  icon: string;
  blurb: string;
}

export interface ToolDef {
  id: string;
  name: string;
  category: CategoryId;
  /** Other sidebar categories that also list this tool (the spec repeats some tools). */
  alsoIn?: CategoryId[];
  description: string;
  keywords: string[];
  aliases?: string[];
  status: ToolStatus;
  /** 'tool' renders through /tool/:id; 'page' links to its own route. */
  kind: 'tool' | 'page';
  route?: string;
  /** Key into the lazy component map (tools/components.ts). Several tools may share one component. */
  component?: string;
  params?: Record<string, unknown>;
  /** Roadmap phase for planned tools. */
  phase?: number;
  formats?: string;
  docs?: string;
  limitations?: string[];
  /** Why a tool is planned/unsupported, or what must be verified first. */
  note?: string;
  icon?: string;
}
