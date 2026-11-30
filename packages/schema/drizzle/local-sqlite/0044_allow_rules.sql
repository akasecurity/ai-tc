CREATE TABLE `allow_rules` (
	`id` text PRIMARY KEY NOT NULL,
	`kind` text NOT NULL,
	`matcher` text NOT NULL,
	`label` text NOT NULL,
	`justification` text NOT NULL,
	`conditions` text,
	`use_count` integer DEFAULT 0 NOT NULL,
	`last_used_at` integer,
	`created_by` text NOT NULL,
	`created_via` text NOT NULL,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	`revoked_at` integer,
	`revoked_by` text,
	`revoke_reason` text
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_allow_rules_active` ON `allow_rules` (`matcher`,`conditions`) WHERE revoked_at IS NULL AND conditions IS NOT NULL;--> statement-breakpoint
CREATE UNIQUE INDEX `uq_allow_rules_active_anywhere` ON `allow_rules` (`matcher`) WHERE revoked_at IS NULL AND conditions IS NULL;