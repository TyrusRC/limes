-- Microsoft Teams as an alert channel. Its webhook URL is a capability, so it lives in `secret` like Slack's.
ALTER TABLE alert_integrations DROP CONSTRAINT alert_integrations_kind_check;
ALTER TABLE alert_integrations ADD CONSTRAINT alert_integrations_kind_check
    CHECK (kind IN ('webhook', 'slack', 'teams', 'jira', 'email'));
