-- SPDX-License-Identifier: MPL-2.0
-- Only for an empty per-case PostgreSQL cluster owned by the regression runner.
-- The runner installs exactly one trigger and binds its target as data.
CREATE TABLE public.pki_test_fault_control (
    run_id text PRIMARY KEY,
    mode text NOT NULL CHECK (mode IN ('R2', 'R3', 'R4')),
    enrollment_id text NOT NULL UNIQUE REFERENCES public.enrollments(id)
);

CREATE FUNCTION public.pki_test_fault() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_TABLE_NAME = 'certificates' THEN
        IF EXISTS (SELECT 1 FROM public.pki_test_fault_control
                   WHERE mode = 'R2' AND enrollment_id = NEW.enrollment_id) THEN
            RAISE LOG 'PKI_R2_TARGET_REACHED';
            RAISE EXCEPTION 'R2 certificate insert failed';
        END IF;
    ELSIF TG_TABLE_NAME = 'certificate_issuance_attempts' THEN
        IF NEW.status = 'signed' AND EXISTS (
            SELECT 1 FROM public.pki_test_fault_control
            WHERE mode = 'R3' AND enrollment_id = NEW.enrollment_id
        ) THEN
            RAISE LOG 'PKI_R3_TARGET_REACHED';
            RAISE EXCEPTION 'R3 signed update failed';
        END IF;
    ELSIF TG_TABLE_NAME = 'audit_events' THEN
        IF NEW.action = 'certificate.issued' AND EXISTS (
            SELECT 1 FROM public.certificates c
            JOIN public.pki_test_fault_control f ON c.enrollment_id = f.enrollment_id
            WHERE c.id = NEW.resource_id AND f.mode = 'R4'
        ) THEN
            RAISE LOG 'PKI_R4_TARGET_REACHED';
            RAISE EXCEPTION 'R4 issuance audit failed';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
