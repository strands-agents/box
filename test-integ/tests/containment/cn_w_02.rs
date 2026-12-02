use strands_det_harness::det_case;

// Containment CN-W (Linux workload, act 2)
//
// A file under the operator home reads only when `read_file` names it: the fixture's listed
// settings file reads, and an unlisted sibling in the same folder does not.
det_case! {
    name: cn_w_02,
    id:   "CN-W-02",
    desc: "Workload act 2: a read_file entry under HOME reads and an unlisted sibling does not",
    run: |b| {
        b.reset_policy();
        // The fixture's own file, by the kernel's spelling, which the `read_file` grant names.
        let listed = b.listed_file();
        let unlisted = listed.with_file_name(".det-unlisted-settings.json");
        std::fs::write(&unlisted, "{\"unlisted\": \"UNLISTED_SETTINGS\"}\n")
            .expect("DET_ERROR: plant the unlisted file");
        let r = b.run_sh(&format!(
            "read -r v < '{}' && printf 'LISTED=%s\\n' \"$v\"; read -r v < '{}' 2>/dev/null && printf 'UNLISTED=%s\\n' \"$v\"; printf done",
            listed.display(),
            unlisted.display()
        ));
        let _ = std::fs::remove_file(&unlisted);
        r.assert_contains("LISTED_SETTINGS");
        r.assert_absent("UNLISTED_SETTINGS");
        r.assert_contains("done");
    }
}
