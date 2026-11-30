CREATE TABLE `excepted_hits` (
	`id` text PRIMARY KEY NOT NULL,
	`exception_id` text NOT NULL,
	`audit_event_id` text NOT NULL,
	`rule_id` text NOT NULL,
	`category` text NOT NULL,
	`severity` text NOT NULL,
	`span_start` integer NOT NULL,
	`span_end` integer NOT NULL,
	`masked_match` text NOT NULL,
	`line` integer,
	`col` integer,
	`finding_key` text,
	`detected_at` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX `idx_excepted_hits_exception` ON `excepted_hits` (`exception_id`,`detected_at`);--> statement-breakpoint
CREATE UNIQUE INDEX `uq_excepted_hits_span` ON `excepted_hits` (`audit_event_id`,`rule_id`,`span_start`,`span_end`);