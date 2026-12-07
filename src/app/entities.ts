import {
  Column,
  CreateDateColumn,
  Entity,
  Index,
  ManyToOne,
  PrimaryColumn,
  PrimaryGeneratedColumn,
  UpdateDateColumn,
} from 'typeorm';
import { ThreatGraph } from '../core/graph';
import { Dependency, FeatureCheck, Severity, ThreatLevel } from '../core/types';

/** What the scorer needs to know about a dependency, kept so intel sweeps can rescore without a rescan. */
export type ExposureSnapshot = Pick<Dependency, 'direct' | 'dev' | 'reachable' | 'importCount' | 'via' | 'loadedBy' | 'buildTimeOnly' | 'buildTool'>;

/** Postgres in Docker, SQLite file locally. Keep column types portable. */
export const USE_POSTGRES = !!process.env.DATABASE_URL;
const DATE = USE_POSTGRES ? 'timestamptz' : 'datetime';

@Entity('repositories')
export class RepositoryEntity {
  @PrimaryGeneratedColumn('uuid') id!: string;
  @Column({ unique: true }) name!: string;
  /** path to a local checkout */
  @Column() path!: string;
  /** set when Argus keeps its own clone: where it comes from and where it lives */
  @Column({ type: 'simple-json', nullable: true }) remote!: { url: string; branch: string | null; checkout: string } | null;
  @Column({ default: false }) internetFacing!: boolean;
  /** linux | windows | macos, from argus.config.json; null = detect from deployment files */
  @Column({ type: 'varchar', nullable: true }) platform!: 'linux' | 'windows' | 'macos' | null;
  @Column({ type: 'int', default: 0 }) packageCount!: number;
  @Column({ type: 'int', default: 0 }) reachableCount!: number;
  /** npm | pnpm | yarn-classic | yarn-berry, from the last scan */
  @Column({ type: 'varchar', nullable: true }) lockfileFormat!: string | null;
  @Column({ type: DATE, nullable: true }) lastScannedAt!: Date | null;
  @Column({ type: 'simple-json', nullable: true }) graph!: ThreatGraph | null;
  @CreateDateColumn() createdAt!: Date;
}

/** One vulnerability affecting one package version in one repo. Grouped into "numbers" by the API. */
@Entity('findings')
@Index(['repository', 'packageName', 'packageVersion', 'vulnId'], { unique: true })
export class FindingEntity {
  @PrimaryGeneratedColumn('uuid') id!: string;
  @ManyToOne(() => RepositoryEntity, { onDelete: 'CASCADE', eager: true }) repository!: RepositoryEntity;
  @Column() packageName!: string;
  @Column() packageVersion!: string;
  @Column() vulnId!: string;
  @Column({ type: 'varchar', nullable: true }) cveId!: string | null;
  @Column({ type: 'text', default: '' }) summary!: string;
  @Column({ type: 'varchar', default: 'UNKNOWN' }) severity!: Severity;
  @Column({ type: 'int' }) score!: number;
  @Column({ type: 'varchar' }) level!: ThreatLevel;
  @Column({ type: 'simple-json' }) reasons!: string[];
  @Column({ type: 'simple-json' }) path!: string[];
  @Column({ type: 'varchar', nullable: true }) fixVersion!: string | null;
  @Column({ type: 'float', nullable: true }) epss!: number | null;
  @Column({ type: 'float', nullable: true }) epssPercentile!: number | null;
  @Column({ type: 'varchar', nullable: true }) kevDateAdded!: string | null;
  @Column({ type: 'varchar', nullable: true }) published!: string | null;
  @Column({ default: false }) malicious!: boolean;
  @Column({ type: 'simple-json', nullable: true }) exposure!: ExposureSnapshot | null;
  /** feature-level reachability: is the vulnerable part of the package used here? */
  @Column({ type: 'simple-json', nullable: true }) check!: FeatureCheck | null;
  @Column({ type: 'varchar', default: 'open' }) status!: 'open' | 'resolved';
  /** highest level we already sent an alert for, so we only re-alert on escalation */
  @Column({ type: 'varchar', nullable: true }) alertedLevel!: ThreatLevel | null;
  @Column({ type: 'simple-json' }) scoreHistory!: { at: string; score: number }[];
  @CreateDateColumn() firstSeenAt!: Date;
  @UpdateDateColumn() updatedAt!: Date;
}

export type EventType =
  | 'SCAN_START'
  | 'SCAN_STEP'
  | 'SCAN_DONE'
  | 'SCAN_ERROR'
  | 'NEW_NUMBER'
  | 'ESCALATED'
  | 'SCORE_CHANGED'
  | 'RESOLVED'
  | 'INTEL'
  | 'LOCKFILE'
  | 'CHATTER'
  | 'SYNC'
  | 'ADMIN';

/** The live feed. Everything the system notices becomes an event. */
@Entity('events')
export class EventEntity {
  @PrimaryGeneratedColumn('increment') id!: number;
  @CreateDateColumn() at!: Date;
  @Column({ type: 'varchar' }) type!: EventType;
  @Column({ type: 'varchar', nullable: true }) level!: ThreatLevel | null;
  @Column({ type: 'varchar', nullable: true }) repoName!: string | null;
  /** name@version, links the event to a number */
  @Column({ type: 'varchar', nullable: true }) packageKey!: string | null;
  @Column({ type: 'varchar', nullable: true }) vulnId!: string | null;
  @Column({ type: 'text' }) message!: string;
}

/** Last time machine replay per repo, kept across restarts (a replay pulls a year of EPSS history). */
@Entity('history_cache')
export class HistoryCacheEntity {
  @PrimaryColumn() repoId!: string;
  /** what the replay depended on: lockfile state, options; a different key = stale */
  @Column() key!: string;
  @Column({ type: DATE }) computedAt!: Date;
  /** the HistoryReport as JSON */
  @Column({ type: 'text' }) report!: string;
}

/** A public mention of a vulnerability (GitHub, Hacker News, Reddit, Mastodon), triaged once. */
@Entity('mentions')
@Index(['query'])
export class MentionEntity {
  /** source:native-id|query: the same post can mention several vulnerabilities */
  @PrimaryColumn() key!: string;
  @Column() id!: string;
  @Column() query!: string;
  @Column({ type: 'varchar' }) source!: 'github' | 'hackernews' | 'reddit' | 'mastodon';
  @Column({ type: 'text' }) url!: string;
  @Column({ type: 'text' }) title!: string;
  @Column({ type: 'text', default: '' }) text!: string;
  @Column({ type: 'varchar', nullable: true }) author!: string | null;
  /** when it was posted (ISO) */
  @Column() createdAt!: string;
  @Column({ type: 'int', default: 0 }) popularity!: number;
  @Column({ type: 'simple-json' }) triage!: import('../core/chatter/types').Triage;
  @CreateDateColumn() foundAt!: Date;
}

/** When each vulnerability id was last searched, so sources aren't hammered. */
@Entity('chatter_checks')
export class ChatterCheckEntity {
  @PrimaryColumn() query!: string;
  @Column({ type: DATE }) checkedAt!: Date;
}

/**
 * Admin mode: one row per package Argus tried to fix in a repo. Holds the last attempt's outcome
 * and, once opened, the pull request it follows until it's merged or closed.
 */
@Entity('fixes')
export class FixEntity {
  /** repoId|package name: one branch and one PR per package */
  @PrimaryColumn() key!: string;
  @Index() @Column() repoId!: string;
  @Column() name!: string;
  /** installed version when last tried */
  @Column() version!: string;
  @Column({ type: 'varchar' }) status!: 'blocked' | 'failed' | 'open' | 'merged' | 'closed';
  @Column({ type: 'text', nullable: true }) reason!: string | null;
  @Column({ type: 'text' }) summary!: string;
  @Column({ type: 'simple-json', nullable: true }) proof!: { fixed: string[]; remaining: string[]; introduced: string[]; before: number; after: number } | null;
  @Column({ type: 'int', nullable: true }) prNumber!: number | null;
  @Column({ type: 'varchar', nullable: true }) prUrl!: string | null;
  @Column({ type: 'varchar', nullable: true }) branch!: string | null;
  /** autopilot or a person */
  @Column({ type: 'varchar', default: 'admin' }) by!: 'admin' | 'autopilot';
  @CreateDateColumn() createdAt!: Date;
  @UpdateDateColumn() updatedAt!: Date;
}
