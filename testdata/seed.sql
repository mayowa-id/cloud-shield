INSERT INTO deployments VALUES
    ('tenant_demo', 'service_api', 'dep_demo'),
    ('tenant_other', 'service_api', 'dep_demo')
ON CONFLICT DO NOTHING;
INSERT INTO event_sources VALUES
    ('fixture_demo', 'tenant_demo', 'service_api', 'dep_demo'),
    ('fixture_other', 'tenant_other', 'service_api', 'dep_demo')
ON CONFLICT DO NOTHING;
