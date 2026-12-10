# Test Results

This file is **generated** by `scripts/gen_test_results.py`; do not edit it by hand.

## Environment

- Python: `3.14.10`
- Command: `python -m pytest -q` (run from the repository root)
- Generated: 2026-12-11 00:11:26 EET
- Output: `docs/TEST_RESULTS.md`

## Summary

| Metric | Count |
|---|---|
| Tests collected | 613 |
| Passed | 613 |
| Failed | 0 |
| Errors | 0 |
| Skipped | 0 |
| Suite time | 116.07 s |

## Tests per file

| Test file | Tests | Passed | Failed | Errors | Skipped | Time (s) |
|---|---:|---:|---:|---:|---:|---:|
| `tests/test_aes.py` | 41 | 41 | 0 | 0 | 0 | 2.12 |
| `tests/test_filetool.py` | 72 | 72 | 0 | 0 | 0 | 61.88 |
| `tests/test_gf256.py` | 24 | 24 | 0 | 0 | 0 | 0.31 |
| `tests/test_hmac.py` | 74 | 74 | 0 | 0 | 0 | 2.67 |
| `tests/test_modes.py` | 104 | 104 | 0 | 0 | 0 | 35.58 |
| `tests/test_numtheory.py` | 34 | 34 | 0 | 0 | 0 | 0.15 |
| `tests/test_rsa.py` | 85 | 85 | 0 | 0 | 0 | 8.64 |
| `tests/test_rules.py` | 132 | 132 | 0 | 0 | 0 | 0.05 |
| `tests/test_sha256.py` | 47 | 47 | 0 | 0 | 0 | 4.66 |
| **Total** | **613** | **613** | **0** | **0** | **0** | **116.07** |

## Every test result

One row per test case, grouped by test file and kept in the order pytest recorded it. `PASS` means the JUnit element had no `failure`, `error` or `skipped` child; `FAIL`, `ERROR` and `SKIP` correspond to those elements. Names are exactly as pytest recorded them, including parametrisation.

### `tests/test_aes.py`

41 tests: 41 passed, 0 failed, 0 errors, 0 skipped, 2.12 s.

| Test | Result | Time (s) |
|---|---|---:|
| `test_v1_sbox_matches_fips_197_figure_7` | PASS | 0.001 |
| `test_v1_sbox_sanity_anchors` | PASS | 0.000 |
| `test_v1_sbox_is_a_permutation` | PASS | 0.000 |
| `test_v1_inverse_sbox_is_the_computed_inverse` | PASS | 0.000 |
| `test_v1_key_expansion_matches_fips_197_appendix_a1` | PASS | 0.000 |
| `test_v1_appendix_b_encrypt_and_decrypt` | PASS | 0.001 |
| `test_v1_appendix_c1_encrypt_and_decrypt` | PASS | 0.001 |
| `test_v2_1000_random_blocks_match_pycryptodome` | PASS | 1.061 |
| `test_v3_roundtrip_random_1000` | PASS | 1.057 |
| `test_v3_encryption_is_deterministic_and_changes_the_block` | PASS | 0.001 |
| `test_v4_accepts_bytearray_and_memoryview` | PASS | 0.001 |
| `test_v4_does_not_mutate_a_bytearray_input` | PASS | 0.001 |
| `test_v4_encrypt_rejects_wrong_block_length[0]` | PASS | 0.001 |
| `test_v4_encrypt_rejects_wrong_block_length[1]` | PASS | 0.000 |
| `test_v4_encrypt_rejects_wrong_block_length[15]` | PASS | 0.000 |
| `test_v4_encrypt_rejects_wrong_block_length[17]` | PASS | 0.000 |
| `test_v4_encrypt_rejects_wrong_block_length[32]` | PASS | 0.000 |
| `test_v4_encrypt_rejects_wrong_key_length[0]` | PASS | 0.000 |
| `test_v4_encrypt_rejects_wrong_key_length[1]` | PASS | 0.000 |
| `test_v4_encrypt_rejects_wrong_key_length[15]` | PASS | 0.000 |
| `test_v4_encrypt_rejects_wrong_key_length[17]` | PASS | 0.000 |
| `test_v4_encrypt_rejects_wrong_key_length[32]` | PASS | 0.000 |
| `test_v4_decrypt_rejects_wrong_block_length[0]` | PASS | 0.000 |
| `test_v4_decrypt_rejects_wrong_block_length[1]` | PASS | 0.000 |
| `test_v4_decrypt_rejects_wrong_block_length[15]` | PASS | 0.000 |
| `test_v4_decrypt_rejects_wrong_block_length[17]` | PASS | 0.000 |
| `test_v4_decrypt_rejects_wrong_block_length[32]` | PASS | 0.000 |
| `test_v4_expand_key_rejects_wrong_length[0]` | PASS | 0.000 |
| `test_v4_expand_key_rejects_wrong_length[1]` | PASS | 0.000 |
| `test_v4_expand_key_rejects_wrong_length[15]` | PASS | 0.000 |
| `test_v4_expand_key_rejects_wrong_length[17]` | PASS | 0.000 |
| `test_v4_expand_key_rejects_wrong_length[32]` | PASS | 0.000 |
| `test_v4_non_bytes_like_raises_type_error[<lambda>0]` | PASS | 0.000 |
| `test_v4_non_bytes_like_raises_type_error[<lambda>1]` | PASS | 0.000 |
| `test_v4_non_bytes_like_raises_type_error[<lambda>2]` | PASS | 0.000 |
| `test_v4_non_bytes_like_raises_type_error[<lambda>3]` | PASS | 0.000 |
| `test_v4_non_bytes_like_raises_type_error[<lambda>4]` | PASS | 0.000 |
| `test_v4_non_bytes_like_raises_type_error[<lambda>5]` | PASS | 0.000 |
| `test_v4_non_bytes_like_raises_type_error[<lambda>6]` | PASS | 0.000 |
| `test_v4_non_bytes_like_raises_type_error[<lambda>7]` | PASS | 0.000 |
| `test_v4_expand_key_does_not_mutate_input` | PASS | 0.000 |

### `tests/test_filetool.py`

72 tests: 72 passed, 0 failed, 0 errors, 0 skipped, 61.88 s.

| Test | Result | Time (s) |
|---|---|---:|
| `test_h1_path_replacement_after_auth` | PASS | 0.042 |
| `test_h1_in_place_mutation_after_auth` | PASS | 0.006 |
| `test_h1_symlink_retarget_after_auth` | PASS | 0.006 |
| `test_h1_auth_failure_preserves_existing_output` | PASS | 0.004 |
| `test_h1_invalid_header_rejected_before_body_read` | PASS | 0.001 |
| `test_h2_secret_output_mode_0600_under_umask_zero` | PASS | 0.001 |
| `test_h2_public_output_honors_umask` | PASS | 0.001 |
| `test_h2_preplanted_collision_is_not_followed` | PASS | 0.001 |
| `test_h2_destination_symlink_target_is_not_modified` | PASS | 0.001 |
| `test_h2_destination_directory_creates_no_temp` | PASS | 0.001 |
| `test_h2_write_failure_preserves_destination_and_removes_temp[write]` | PASS | 0.001 |
| `test_h2_write_failure_preserves_destination_and_removes_temp[fsync]` | PASS | 0.001 |
| `test_h2_write_failure_preserves_destination_and_removes_temp[replace]` | PASS | 0.001 |
| `test_h2_file_and_directory_fsync_after_rename` | PASS | 0.001 |
| `test_h2_decrypt_output_is_mode_0600_under_umask_zero` | PASS | 0.005 |
| `test_h2_decrypt_output_is_mode_0600_under_umask_077` | PASS | 0.006 |
| `test_h2_cli_decrypt_output_is_mode_0600_under_umask_zero` | PASS | 0.008 |
| `test_h2_directory_fsync_failure_does_not_fail_or_corrupt_write` | PASS | 0.001 |
| `test_h2_directory_open_failure_does_not_fail_or_corrupt_write` | PASS | 0.001 |
| `test_v1_hash_matches_official_vectors[V1-SHA256-EMPTY-]` | PASS | 0.001 |
| `test_v1_hash_matches_official_vectors[V1-SHA256-ABC-abc]` | PASS | 0.001 |
| `test_v1_hmac_matches_rfc4231_case1` | PASS | 0.090 |
| `test_v1_container_layout` | PASS | 0.007 |
| `test_v2_hash_and_hmac_match_reference` | PASS | 3.922 |
| `test_v2_signatures_match_pycryptodome_both_directions` | PASS | 2.625 |
| `test_v3_encrypt_decrypt_roundtrip[0]` | PASS | 0.003 |
| `test_v3_encrypt_decrypt_roundtrip[1]` | PASS | 0.003 |
| `test_v3_encrypt_decrypt_roundtrip[15]` | PASS | 0.003 |
| `test_v3_encrypt_decrypt_roundtrip[16]` | PASS | 0.003 |
| `test_v3_encrypt_decrypt_roundtrip[17]` | PASS | 0.003 |
| `test_v3_encrypt_decrypt_roundtrip[65536]` | PASS | 2.886 |
| `test_v3_encrypt_decrypt_roundtrip[65537]` | PASS | 2.920 |
| `test_v3_one_megabyte_roundtrip` | PASS | 46.788 |
| `test_v3_all_then_decrypt_and_verify` | PASS | 0.247 |
| `test_v3_decrypt_default_name_never_original` | PASS | 0.103 |
| `test_v4_bit_flip_in_every_region_rejected[magic-first]` | PASS | 0.003 |
| `test_v4_bit_flip_in_every_region_rejected[magic-last]` | PASS | 0.003 |
| `test_v4_bit_flip_in_every_region_rejected[version]` | PASS | 0.003 |
| `test_v4_bit_flip_in_every_region_rejected[iv-first]` | PASS | 0.004 |
| `test_v4_bit_flip_in_every_region_rejected[iv-last]` | PASS | 0.004 |
| `test_v4_bit_flip_in_every_region_rejected[ciphertext-first]` | PASS | 0.005 |
| `test_v4_bit_flip_in_every_region_rejected[ciphertext-last]` | PASS | 0.005 |
| `test_v4_bit_flip_in_every_region_rejected[tag-first]` | PASS | 0.005 |
| `test_v4_bit_flip_in_every_region_rejected[tag-last]` | PASS | 0.005 |
| `test_v4_truncated_container_rejected[1]` | PASS | 0.005 |
| `test_v4_truncated_container_rejected[16]` | PASS | 0.004 |
| `test_v4_truncated_container_rejected[33]` | PASS | 0.004 |
| `test_v4_empty_short_and_wrong_magic_rejected` | PASS | 0.002 |
| `test_v4_tag_is_verified_before_decryption` | PASS | 0.003 |
| `test_v4_wrong_aes_key_rejected` | PASS | 0.003 |
| `test_v4_wrong_mac_key_rejected` | PASS | 0.003 |
| `test_v4_key_separation_refused` | PASS | 0.001 |
| `test_v4_key_separation_refused_by_cli` | PASS | 0.062 |
| `test_v4_encrypting_twice_uses_different_ivs` | PASS | 0.004 |
| `test_v4_input_equals_output_refused` | PASS | 0.004 |
| `test_v4_directory_as_input` | PASS | 0.002 |
| `test_v4_missing_file` | PASS | 0.002 |
| `test_v4_missing_key_file` | PASS | 0.003 |
| `test_v4_corrupt_key_files` | PASS | 0.001 |
| `test_v4_secret_key_files_are_mode_0600` | PASS | 0.000 |
| `test_v4_keygen_refuses_to_overwrite` | PASS | 0.039 |
| `test_v4_modified_file_fails_verify_original_passes` | PASS | 0.002 |
| `test_v4_signature_from_another_key_fails` | PASS | 0.018 |
| `test_v4_verify_prints_invalid_and_exits_1` | PASS | 0.099 |
| `test_cli_full_workflow` | PASS | 0.392 |
| `test_cli_error_prefix_and_no_traceback` | PASS | 0.384 |
| `test_cli_exit_codes` | PASS | 0.200 |
| `test_cli_interactive_with_existing_keys` | PASS | 0.127 |
| `test_cli_interactive_no_keys_answer_n` | PASS | 0.049 |
| `test_cli_interactive_no_keys_answer_y_generates` | PASS | 0.668 |
| `test_cli_runs_from_a_different_working_directory` | PASS | 0.067 |
| `test_gitignore_covers_generated_artifacts` | PASS | 0.000 |

### `tests/test_gf256.py`

24 tests: 24 passed, 0 failed, 0 errors, 0 skipped, 0.31 s.

| Test | Result | Time (s) |
|---|---|---:|
| `test_v1_known_multiplications` | PASS | 0.000 |
| `test_v1_known_inverses` | PASS | 0.000 |
| `test_v1_every_nonzero_element_has_inverse` | PASS | 0.004 |
| `test_v2_all_65536_products_match_polynomial_reference` | PASS | 0.118 |
| `test_v2_inverses_match_brute_force_reference` | PASS | 0.033 |
| `test_v2_commutativity_exhaustive` | PASS | 0.125 |
| `test_v3_multiplicative_identities` | PASS | 0.001 |
| `test_v3_inverse_involution` | PASS | 0.008 |
| `test_v3_associativity_random_1000` | PASS | 0.006 |
| `test_v3_distributivity_random_1000` | PASS | 0.006 |
| `test_v3_result_is_always_a_byte` | PASS | 0.005 |
| `test_v4_non_integers_raise_type_error[<lambda>0]` | PASS | 0.000 |
| `test_v4_non_integers_raise_type_error[<lambda>1]` | PASS | 0.000 |
| `test_v4_non_integers_raise_type_error[<lambda>2]` | PASS | 0.000 |
| `test_v4_non_integers_raise_type_error[<lambda>3]` | PASS | 0.000 |
| `test_v4_non_integers_raise_type_error[<lambda>4]` | PASS | 0.000 |
| `test_v4_non_integers_raise_type_error[<lambda>5]` | PASS | 0.000 |
| `test_v4_non_integers_raise_type_error[<lambda>6]` | PASS | 0.000 |
| `test_v4_non_integers_raise_type_error[<lambda>7]` | PASS | 0.000 |
| `test_v4_out_of_range_raises_value_error[<lambda>0]` | PASS | 0.000 |
| `test_v4_out_of_range_raises_value_error[<lambda>1]` | PASS | 0.000 |
| `test_v4_out_of_range_raises_value_error[<lambda>2]` | PASS | 0.000 |
| `test_v4_out_of_range_raises_value_error[<lambda>3]` | PASS | 0.000 |
| `test_v4_out_of_range_raises_value_error[<lambda>4]` | PASS | 0.000 |

### `tests/test_hmac.py`

74 tests: 74 passed, 0 failed, 0 errors, 0 skipped, 2.67 s.

| Test | Result | Time (s) |
|---|---|---:|
| `test_v1_hmac_rfc4231_vectors[V1-HMAC-RFC4231-1]` | PASS | 0.001 |
| `test_v1_hmac_rfc4231_vectors[V1-HMAC-RFC4231-2]` | PASS | 0.001 |
| `test_v1_hmac_rfc4231_vectors[V1-HMAC-RFC4231-3]` | PASS | 0.001 |
| `test_v1_hmac_rfc4231_vectors[V1-HMAC-RFC4231-4]` | PASS | 0.001 |
| `test_v1_hmac_rfc4231_vectors[V1-HMAC-RFC4231-6]` | PASS | 0.002 |
| `test_v1_hmac_rfc4231_vectors[V1-HMAC-RFC4231-7]` | PASS | 0.002 |
| `test_v1_rfc4231_cases_6_and_7_use_long_keys` | PASS | 0.000 |
| `test_v2_random_1000_key_message_pairs_match_hmac` | PASS | 2.323 |
| `test_v2_long_key_hashing_path_matches_hmac` | PASS | 0.189 |
| `test_v3_incremental_update_matches_one_shot[1]` | PASS | 0.008 |
| `test_v3_incremental_update_matches_one_shot[7]` | PASS | 0.007 |
| `test_v3_incremental_update_matches_one_shot[31]` | PASS | 0.007 |
| `test_v3_incremental_update_matches_one_shot[63]` | PASS | 0.007 |
| `test_v3_incremental_update_matches_one_shot[64]` | PASS | 0.007 |
| `test_v3_incremental_update_matches_one_shot[65]` | PASS | 0.007 |
| `test_v3_incremental_update_matches_one_shot[127]` | PASS | 0.008 |
| `test_v3_incremental_update_matches_one_shot[128]` | PASS | 0.007 |
| `test_v3_digest_is_idempotent_and_does_not_consume_state` | PASS | 0.001 |
| `test_v3_update_after_digest_continues_from_the_same_state` | PASS | 0.002 |
| `test_v3_empty_update_is_a_no_op` | PASS | 0.001 |
| `test_v4_key_and_message_length_boundaries[0-0]` | PASS | 0.001 |
| `test_v4_key_and_message_length_boundaries[0-1]` | PASS | 0.001 |
| `test_v4_key_and_message_length_boundaries[0-32]` | PASS | 0.001 |
| `test_v4_key_and_message_length_boundaries[0-63]` | PASS | 0.001 |
| `test_v4_key_and_message_length_boundaries[0-64]` | PASS | 0.001 |
| `test_v4_key_and_message_length_boundaries[0-65]` | PASS | 0.001 |
| `test_v4_key_and_message_length_boundaries[0-131]` | PASS | 0.002 |
| `test_v4_key_and_message_length_boundaries[1-0]` | PASS | 0.001 |
| `test_v4_key_and_message_length_boundaries[1-1]` | PASS | 0.001 |
| `test_v4_key_and_message_length_boundaries[1-32]` | PASS | 0.001 |
| `test_v4_key_and_message_length_boundaries[1-63]` | PASS | 0.001 |
| `test_v4_key_and_message_length_boundaries[1-64]` | PASS | 0.001 |
| `test_v4_key_and_message_length_boundaries[1-65]` | PASS | 0.001 |
| `test_v4_key_and_message_length_boundaries[1-131]` | PASS | 0.002 |
| `test_v4_key_and_message_length_boundaries[63-0]` | PASS | 0.001 |
| `test_v4_key_and_message_length_boundaries[63-1]` | PASS | 0.001 |
| `test_v4_key_and_message_length_boundaries[63-32]` | PASS | 0.001 |
| `test_v4_key_and_message_length_boundaries[63-63]` | PASS | 0.001 |
| `test_v4_key_and_message_length_boundaries[63-64]` | PASS | 0.001 |
| `test_v4_key_and_message_length_boundaries[63-65]` | PASS | 0.002 |
| `test_v4_key_and_message_length_boundaries[63-131]` | PASS | 0.002 |
| `test_v4_key_and_message_length_boundaries[64-0]` | PASS | 0.001 |
| `test_v4_key_and_message_length_boundaries[64-1]` | PASS | 0.001 |
| `test_v4_key_and_message_length_boundaries[64-32]` | PASS | 0.002 |
| `test_v4_key_and_message_length_boundaries[64-63]` | PASS | 0.002 |
| `test_v4_key_and_message_length_boundaries[64-64]` | PASS | 0.001 |
| `test_v4_key_and_message_length_boundaries[64-65]` | PASS | 0.002 |
| `test_v4_key_and_message_length_boundaries[64-131]` | PASS | 0.002 |
| `test_v4_key_and_message_length_boundaries[65-0]` | PASS | 0.001 |
| `test_v4_key_and_message_length_boundaries[65-1]` | PASS | 0.001 |
| `test_v4_key_and_message_length_boundaries[65-32]` | PASS | 0.001 |
| `test_v4_key_and_message_length_boundaries[65-63]` | PASS | 0.001 |
| `test_v4_key_and_message_length_boundaries[65-64]` | PASS | 0.002 |
| `test_v4_key_and_message_length_boundaries[65-65]` | PASS | 0.002 |
| `test_v4_key_and_message_length_boundaries[65-131]` | PASS | 0.002 |
| `test_v4_key_and_message_length_boundaries[1000-0]` | PASS | 0.005 |
| `test_v4_key_and_message_length_boundaries[1000-1]` | PASS | 0.004 |
| `test_v4_key_and_message_length_boundaries[1000-32]` | PASS | 0.004 |
| `test_v4_key_and_message_length_boundaries[1000-63]` | PASS | 0.004 |
| `test_v4_key_and_message_length_boundaries[1000-64]` | PASS | 0.005 |
| `test_v4_key_and_message_length_boundaries[1000-65]` | PASS | 0.004 |
| `test_v4_key_and_message_length_boundaries[1000-131]` | PASS | 0.004 |
| `test_v4_digest_is_always_32_bytes` | PASS | 0.005 |
| `test_v4_accepts_bytes_like_without_mutating_input` | PASS | 0.002 |
| `test_v4_hmac_rejects_non_bytes_like_key[key]` | PASS | 0.000 |
| `test_v4_hmac_rejects_non_bytes_like_key[123]` | PASS | 0.000 |
| `test_v4_hmac_rejects_non_bytes_like_key[None]` | PASS | 0.000 |
| `test_v4_hmac_rejects_non_bytes_like_key[value3]` | PASS | 0.000 |
| `test_v4_hmac_rejects_non_bytes_like_key[value4]` | PASS | 0.000 |
| `test_v4_hmac_rejects_non_bytes_like_message[message]` | PASS | 0.001 |
| `test_v4_hmac_rejects_non_bytes_like_message[123]` | PASS | 0.001 |
| `test_v4_hmac_rejects_non_bytes_like_message[None]` | PASS | 0.001 |
| `test_v4_hmac_rejects_non_bytes_like_message[value3]` | PASS | 0.001 |
| `test_v4_hmac_rejects_non_bytes_like_message[value4]` | PASS | 0.001 |

### `tests/test_modes.py`

104 tests: 104 passed, 0 failed, 0 errors, 0 skipped, 35.58 s.

| Test | Result | Time (s) |
|---|---|---:|
| `test_v1_pkcs7_examples` | PASS | 0.000 |
| `test_v1_pkcs7_roundtrip_all_lengths[0]` | PASS | 0.000 |
| `test_v1_pkcs7_roundtrip_all_lengths[1]` | PASS | 0.000 |
| `test_v1_pkcs7_roundtrip_all_lengths[2]` | PASS | 0.000 |
| `test_v1_pkcs7_roundtrip_all_lengths[15]` | PASS | 0.000 |
| `test_v1_pkcs7_roundtrip_all_lengths[16]` | PASS | 0.000 |
| `test_v1_pkcs7_roundtrip_all_lengths[17]` | PASS | 0.000 |
| `test_v1_pkcs7_roundtrip_all_lengths[31]` | PASS | 0.000 |
| `test_v1_pkcs7_roundtrip_all_lengths[32]` | PASS | 0.000 |
| `test_v1_pkcs7_roundtrip_all_lengths[33]` | PASS | 0.000 |
| `test_v1_pkcs7_roundtrip_all_lengths[55]` | PASS | 0.000 |
| `test_v1_pkcs7_roundtrip_all_lengths[56]` | PASS | 0.000 |
| `test_v1_pkcs7_roundtrip_all_lengths[64]` | PASS | 0.000 |
| `test_v1_pkcs7_roundtrip_all_lengths[255]` | PASS | 0.000 |
| `test_v1_pkcs7_roundtrip_all_lengths[256]` | PASS | 0.000 |
| `test_v1_pkcs7_custom_block_sizes[1]` | PASS | 0.000 |
| `test_v1_pkcs7_custom_block_sizes[2]` | PASS | 0.000 |
| `test_v1_pkcs7_custom_block_sizes[7]` | PASS | 0.000 |
| `test_v1_pkcs7_custom_block_sizes[8]` | PASS | 0.000 |
| `test_v1_pkcs7_custom_block_sizes[16]` | PASS | 0.000 |
| `test_v1_pkcs7_custom_block_sizes[255]` | PASS | 0.000 |
| `test_v1_cbc_sp800_38a_raw_encrypt_and_decrypt` | PASS | 0.003 |
| `test_v1_cbc_sp800_38a_with_padding_prefix` | PASS | 0.005 |
| `test_v1_ctr_sp800_38a_raw_encrypt_and_decrypt` | PASS | 0.002 |
| `test_v2_pkcs7_padding_matches_pycryptodome` | PASS | 0.002 |
| `test_v2_cbc_random_1000_against_pycryptodome` | PASS | 19.976 |
| `test_v2_ctr_random_1000_against_cryptography` | PASS | 12.398 |
| `test_v3_cbc_roundtrip_random_100` | PASS | 1.983 |
| `test_v3_ctr_roundtrip_random_100` | PASS | 1.189 |
| `test_v4_pkcs7_unpad_rejects_invalid_padding[]` | PASS | 0.000 |
| `test_v4_pkcs7_unpad_rejects_invalid_padding[\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00]` | PASS | 0.000 |
| `test_v4_pkcs7_unpad_rejects_invalid_padding[\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00]` | PASS | 0.000 |
| `test_v4_pkcs7_unpad_rejects_invalid_padding[\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00]` | PASS | 0.000 |
| `test_v4_pkcs7_unpad_rejects_invalid_padding[\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x11]` | PASS | 0.000 |
| `test_v4_pkcs7_unpad_rejects_invalid_padding[\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x03\x02\x03]` | PASS | 0.000 |
| `test_v4_pkcs7_unpad_rejects_invalid_padding_for_custom_block` | PASS | 0.000 |
| `test_v4_pkcs7_rejects_invalid_block_values[0]` | PASS | 0.000 |
| `test_v4_pkcs7_rejects_invalid_block_values[-1]` | PASS | 0.000 |
| `test_v4_pkcs7_rejects_invalid_block_values[256]` | PASS | 0.000 |
| `test_v4_pkcs7_rejects_invalid_block_values[1000]` | PASS | 0.000 |
| `test_v4_pkcs7_rejects_non_integer_block_values[1.5]` | PASS | 0.000 |
| `test_v4_pkcs7_rejects_non_integer_block_values[16]` | PASS | 0.000 |
| `test_v4_pkcs7_rejects_non_integer_block_values[None]` | PASS | 0.000 |
| `test_v4_pkcs7_rejects_non_integer_block_values[True]` | PASS | 0.000 |
| `test_v4_pkcs7_rejects_non_integer_block_values[False]` | PASS | 0.000 |
| `test_v4_non_bytes_like_raises_type_error[<lambda>0]` | PASS | 0.000 |
| `test_v4_non_bytes_like_raises_type_error[<lambda>1]` | PASS | 0.000 |
| `test_v4_non_bytes_like_raises_type_error[<lambda>2]` | PASS | 0.000 |
| `test_v4_non_bytes_like_raises_type_error[<lambda>3]` | PASS | 0.000 |
| `test_v4_non_bytes_like_raises_type_error[<lambda>4]` | PASS | 0.000 |
| `test_v4_non_bytes_like_raises_type_error[<lambda>5]` | PASS | 0.000 |
| `test_v4_non_bytes_like_raises_type_error[<lambda>6]` | PASS | 0.000 |
| `test_v4_non_bytes_like_raises_type_error[<lambda>7]` | PASS | 0.000 |
| `test_v4_non_bytes_like_raises_type_error[<lambda>8]` | PASS | 0.000 |
| `test_v4_non_bytes_like_raises_type_error[<lambda>9]` | PASS | 0.000 |
| `test_v4_non_bytes_like_raises_type_error[<lambda>10]` | PASS | 0.000 |
| `test_v4_non_bytes_like_raises_type_error[<lambda>11]` | PASS | 0.000 |
| `test_v4_cbc_rejects_wrong_key_or_iv_length[0]` | PASS | 0.000 |
| `test_v4_cbc_rejects_wrong_key_or_iv_length[1]` | PASS | 0.000 |
| `test_v4_cbc_rejects_wrong_key_or_iv_length[15]` | PASS | 0.000 |
| `test_v4_cbc_rejects_wrong_key_or_iv_length[17]` | PASS | 0.000 |
| `test_v4_cbc_rejects_wrong_key_or_iv_length[32]` | PASS | 0.000 |
| `test_v4_ctr_rejects_wrong_key_length[0]` | PASS | 0.000 |
| `test_v4_ctr_rejects_wrong_key_length[1]` | PASS | 0.000 |
| `test_v4_ctr_rejects_wrong_key_length[8]` | PASS | 0.000 |
| `test_v4_ctr_rejects_wrong_key_length[15]` | PASS | 0.000 |
| `test_v4_ctr_rejects_wrong_key_length[17]` | PASS | 0.000 |
| `test_v4_ctr_rejects_wrong_key_length[32]` | PASS | 0.000 |
| `test_v4_ctr_rejects_wrong_nonce_length[0]` | PASS | 0.000 |
| `test_v4_ctr_rejects_wrong_nonce_length[1]` | PASS | 0.000 |
| `test_v4_ctr_rejects_wrong_nonce_length[7]` | PASS | 0.000 |
| `test_v4_ctr_rejects_wrong_nonce_length[9]` | PASS | 0.000 |
| `test_v4_ctr_rejects_wrong_nonce_length[16]` | PASS | 0.000 |
| `test_v4_ctr_rejects_wrong_nonce_length[32]` | PASS | 0.000 |
| `test_v4_cbc_decrypt_rejects_invalid_ciphertext_length[0]` | PASS | 0.000 |
| `test_v4_cbc_decrypt_rejects_invalid_ciphertext_length[1]` | PASS | 0.000 |
| `test_v4_cbc_decrypt_rejects_invalid_ciphertext_length[15]` | PASS | 0.000 |
| `test_v4_cbc_decrypt_rejects_invalid_ciphertext_length[17]` | PASS | 0.000 |
| `test_v4_cbc_decrypt_rejects_invalid_ciphertext_length[32]` | PASS | 0.001 |
| `test_v4_cbc_raw_rejects_non_block_multiple[1]` | PASS | 0.000 |
| `test_v4_cbc_raw_rejects_non_block_multiple[15]` | PASS | 0.000 |
| `test_v4_cbc_raw_rejects_non_block_multiple[17]` | PASS | 0.000 |
| `test_v4_cbc_raw_rejects_non_block_multiple[31]` | PASS | 0.000 |
| `test_v4_cbc_raw_rejects_non_block_multiple[33]` | PASS | 0.000 |
| `test_v4_cbc_block_boundary_lengths[1]` | PASS | 0.001 |
| `test_v4_cbc_block_boundary_lengths[15]` | PASS | 0.001 |
| `test_v4_cbc_block_boundary_lengths[16]` | PASS | 0.001 |
| `test_v4_cbc_block_boundary_lengths[17]` | PASS | 0.001 |
| `test_v4_cbc_block_boundary_lengths[31]` | PASS | 0.001 |
| `test_v4_cbc_block_boundary_lengths[32]` | PASS | 0.002 |
| `test_v4_cbc_block_boundary_lengths[33]` | PASS | 0.002 |
| `test_v4_ctr_block_boundary_lengths[1]` | PASS | 0.001 |
| `test_v4_ctr_block_boundary_lengths[15]` | PASS | 0.001 |
| `test_v4_ctr_block_boundary_lengths[16]` | PASS | 0.001 |
| `test_v4_ctr_block_boundary_lengths[17]` | PASS | 0.001 |
| `test_v4_ctr_block_boundary_lengths[31]` | PASS | 0.001 |
| `test_v4_ctr_block_boundary_lengths[32]` | PASS | 0.001 |
| `test_v4_ctr_block_boundary_lengths[33]` | PASS | 0.001 |
| `test_v4_cbc_and_ctr_empty_inputs` | PASS | 0.001 |
| `test_v4_cbc_wrong_key_is_rejected_or_changes_the_plaintext` | PASS | 0.002 |
| `test_v4_cbc_tampered_ciphertext_is_rejected_or_changes_the_plaintext` | PASS | 0.003 |
| `test_v4_ctr_accepts_bytearray_and_memoryview` | PASS | 0.001 |
| `test_v4_ctr_internal_128_bit_counter_overflow` | PASS | 0.001 |
| `test_v4_internal_helpers_validate_counter_length` | PASS | 0.000 |

### `tests/test_numtheory.py`

34 tests: 34 passed, 0 failed, 0 errors, 0 skipped, 0.15 s.

| Test | Result | Time (s) |
|---|---|---:|
| `test_v1_egcd_known_case` | PASS | 0.000 |
| `test_v1_modinv_known_case` | PASS | 0.000 |
| `test_v1_modexp_known_case` | PASS | 0.000 |
| `test_v1_crt_known_case` | PASS | 0.000 |
| `test_v1_known_primes` | PASS | 0.004 |
| `test_v1_known_composites_and_edges` | PASS | 0.000 |
| `test_v1_carmichael_numbers_are_rejected` | PASS | 0.000 |
| `test_v1_strong_pseudoprimes_are_rejected` | PASS | 0.000 |
| `test_v1_small_range_matches_trial_division` | PASS | 0.000 |
| `test_v1_gen_prime_properties` | PASS | 0.007 |
| `test_v2_egcd_random_1000` | PASS | 0.005 |
| `test_v2_modinv_random_1000` | PASS | 0.004 |
| `test_v2_modexp_random_1000` | PASS | 0.003 |
| `test_v2_crt_random_1000` | PASS | 0.009 |
| `test_v2_primality_random_1000` | PASS | 0.114 |
| `test_v3_modinv_involution_100` | PASS | 0.001 |
| `test_v3_modexp_composition_100` | PASS | 0.001 |
| `test_v3_crt_reconstruction_is_unique` | PASS | 0.002 |
| `test_v4_egcd_zero_and_negative_inputs` | PASS | 0.000 |
| `test_v4_modinv_edge_cases` | PASS | 0.000 |
| `test_v4_modexp_edge_cases` | PASS | 0.000 |
| `test_v4_primality_edge_cases` | PASS | 0.000 |
| `test_v4_gen_prime_rejects_invalid_sizes` | PASS | 0.000 |
| `test_v4_crt_rejects_invalid_inputs` | PASS | 0.000 |
| `test_v4_crt_accepts_modulus_one_and_negative_residues` | PASS | 0.000 |
| `test_v4_type_errors[<lambda>0]` | PASS | 0.000 |
| `test_v4_type_errors[<lambda>1]` | PASS | 0.000 |
| `test_v4_type_errors[<lambda>2]` | PASS | 0.000 |
| `test_v4_type_errors[<lambda>3]` | PASS | 0.000 |
| `test_v4_type_errors[<lambda>4]` | PASS | 0.000 |
| `test_v4_type_errors[<lambda>5]` | PASS | 0.000 |
| `test_v4_type_errors[<lambda>6]` | PASS | 0.000 |
| `test_v4_type_errors[<lambda>7]` | PASS | 0.000 |
| `test_v4_type_errors[<lambda>8]` | PASS | 0.000 |

### `tests/test_rsa.py`

85 tests: 85 passed, 0 failed, 0 errors, 0 skipped, 8.64 s.

| Test | Result | Time (s) |
|---|---|---:|
| `test_v1_textbook_known_ciphertext` | PASS | 0.000 |
| `test_v1_textbook_all_3233_messages` | PASS | 0.033 |
| `test_v1_digestinfo_prefix_rebuilt_from_der` | PASS | 0.019 |
| `test_v1_emsa_pkcs1_v15_layout` | PASS | 0.001 |
| `test_v1_sign_and_decrypt_use_crt` | PASS | 0.001 |
| `test_v1_namedtuple_and_plain_tuple_access` | PASS | 0.000 |
| `test_v2_reference_key_matches_crt_parameters` | PASS | 0.005 |
| `test_v2_1000_random_messages_match_reference` | PASS | 3.474 |
| `test_v2_generated_512_bit_key_parameters` | PASS | 0.005 |
| `test_v2_2048_bit_key_matches_reference` | PASS | 1.095 |
| `test_v3_raw_encrypt_decrypt_roundtrip` | PASS | 0.411 |
| `test_v3_sign_verify_roundtrip_lengths_0_to_1000` | PASS | 3.266 |
| `test_v3_sign_digest_matches_sign` | PASS | 0.012 |
| `test_v4_tampered_signature_rejected[0]` | PASS | 0.001 |
| `test_v4_tampered_signature_rejected[1]` | PASS | 0.001 |
| `test_v4_tampered_signature_rejected[31]` | PASS | 0.001 |
| `test_v4_tampered_signature_rejected[-2]` | PASS | 0.001 |
| `test_v4_tampered_signature_rejected[-1]` | PASS | 0.001 |
| `test_v4_wrong_message_rejected` | PASS | 0.001 |
| `test_v4_wrong_key_rejected` | PASS | 0.021 |
| `test_v4_wrong_signature_length_rejected[0]` | PASS | 0.000 |
| `test_v4_wrong_signature_length_rejected[1]` | PASS | 0.000 |
| `test_v4_wrong_signature_length_rejected[61]` | PASS | 0.000 |
| `test_v4_wrong_signature_length_rejected[63]` | PASS | 0.000 |
| `test_v4_wrong_signature_length_rejected[65]` | PASS | 0.000 |
| `test_v4_wrong_signature_length_rejected[128]` | PASS | 0.000 |
| `test_v4_signature_not_less_than_n_rejected` | PASS | 0.000 |
| `test_v4_all_zero_signature_rejected` | PASS | 0.000 |
| `test_v4_verify_uses_secrets_compare_digest` | PASS | 0.001 |
| `test_v4_verify_checks_signature_before_hashing` | PASS | 0.011 |
| `test_v4_verify_rejects_small_modulus_before_hashing` | PASS | 0.000 |
| `test_v4_leading_zero_signature_kept_and_verified` | PASS | 0.074 |
| `test_v4_noncanonical_em_with_extra_zero_rejected` | PASS | 0.001 |
| `test_v4_wrong_digestinfo_byte_rejected` | PASS | 0.001 |
| `test_v4_raw_out_of_range_values_rejected` | PASS | 0.000 |
| `test_v4_keygen_rejects_bad_bits[-1]` | PASS | 0.000 |
| `test_v4_keygen_rejects_bad_bits[0]` | PASS | 0.000 |
| `test_v4_keygen_rejects_bad_bits[2]` | PASS | 0.000 |
| `test_v4_keygen_rejects_bad_bits[256]` | PASS | 0.000 |
| `test_v4_keygen_rejects_bad_bits[511]` | PASS | 0.000 |
| `test_v4_keygen_rejects_bad_bits[512.0]` | PASS | 0.000 |
| `test_v4_keygen_rejects_bad_bits[512]` | PASS | 0.000 |
| `test_v4_keygen_rejects_bad_bits[None]` | PASS | 0.000 |
| `test_v4_keygen_rejects_bad_bits[True]` | PASS | 0.000 |
| `test_v4_keygen_rejects_bad_e[0]` | PASS | 0.000 |
| `test_v4_keygen_rejects_bad_e[1]` | PASS | 0.000 |
| `test_v4_keygen_rejects_bad_e[2]` | PASS | 0.000 |
| `test_v4_keygen_rejects_bad_e[4]` | PASS | 0.000 |
| `test_v4_keygen_rejects_bad_e[-3]` | PASS | 0.000 |
| `test_v4_keygen_rejects_bad_e[65537.0]` | PASS | 0.000 |
| `test_v4_keygen_rejects_bad_e[65537]` | PASS | 0.000 |
| `test_v4_keygen_rejects_bad_e[None]` | PASS | 0.000 |
| `test_v4_keygen_rejects_bad_e[True]` | PASS | 0.000 |
| `test_v4_keygen_rejects_e_at_or_above_bound` | PASS | 0.000 |
| `test_v4_keygen_supports_odd_bit_length` | PASS | 0.022 |
| `test_v4_generated_keys_have_distinct_primes` | PASS | 0.113 |
| `test_v4_keygen_stops_after_100_failed_attempts` | PASS | 0.010 |
| `test_v4_keygen_rejects_wrong_modulus_bit_length` | PASS | 0.019 |
| `test_v4_emsa_minimum_modulus_boundary[496-62]` | PASS | 0.017 |
| `test_v4_emsa_minimum_modulus_boundary[488-61]` | PASS | 0.019 |
| `test_v4_corrupted_private_key_rejected[n]` | PASS | 0.000 |
| `test_v4_corrupted_private_key_rejected[p-times-q]` | PASS | 0.000 |
| `test_v4_corrupted_private_key_rejected[qinv]` | PASS | 0.000 |
| `test_v4_corrupted_private_key_rejected[dp]` | PASS | 0.000 |
| `test_v4_corrupted_private_key_rejected[dq]` | PASS | 0.000 |
| `test_v4_private_key_wrong_length_or_type_rejected` | PASS | 0.000 |
| `test_v4_private_key_rejects_non_int_fields[0]` | PASS | 0.000 |
| `test_v4_private_key_rejects_non_int_fields[1]` | PASS | 0.000 |
| `test_v4_private_key_rejects_non_int_fields[2]` | PASS | 0.000 |
| `test_v4_private_key_rejects_non_int_fields[3]` | PASS | 0.000 |
| `test_v4_private_key_rejects_non_int_fields[4]` | PASS | 0.000 |
| `test_v4_private_key_rejects_non_int_fields[5]` | PASS | 0.000 |
| `test_v4_private_key_rejects_non_int_fields[6]` | PASS | 0.000 |
| `test_v4_invalid_public_key_rejected[None]` | PASS | 0.000 |
| `test_v4_invalid_public_key_rejected[3233]` | PASS | 0.000 |
| `test_v4_invalid_public_key_rejected[public2]` | PASS | 0.000 |
| `test_v4_invalid_public_key_rejected[public3]` | PASS | 0.000 |
| `test_v4_invalid_public_key_rejected[public4]` | PASS | 0.000 |
| `test_v4_invalid_public_key_rejected[public5]` | PASS | 0.000 |
| `test_v4_invalid_public_key_rejected[public6]` | PASS | 0.000 |
| `test_v4_invalid_public_key_rejected[public7]` | PASS | 0.000 |
| `test_v4_invalid_public_key_rejected[public8]` | PASS | 0.000 |
| `test_v4_invalid_public_key_rejected[public9]` | PASS | 0.000 |
| `test_v4_bytes_like_inputs` | PASS | 0.002 |
| `test_v4_type_errors` | PASS | 0.001 |

### `tests/test_rules.py`

132 tests: 132 passed, 0 failed, 0 errors, 0 skipped, 0.05 s.

| Test | Result | Time (s) |
|---|---|---:|
| `test_forbidden_imports_are_flagged[import hashlib]` | PASS | 0.000 |
| `test_forbidden_imports_are_flagged[import hmac]` | PASS | 0.000 |
| `test_forbidden_imports_are_flagged[import cryptography]` | PASS | 0.000 |
| `test_forbidden_imports_are_flagged[from cryptography.hazmat.primitives import hashes]` | PASS | 0.000 |
| `test_forbidden_imports_are_flagged[from Crypto.Cipher import AES]` | PASS | 0.000 |
| `test_forbidden_imports_are_flagged[import Crypto]` | PASS | 0.000 |
| `test_forbidden_imports_are_flagged[import random]` | PASS | 0.000 |
| `test_forbidden_imports_are_flagged[from random import randrange]` | PASS | 0.000 |
| `test_forbidden_imports_are_flagged[import math]` | PASS | 0.000 |
| `test_forbidden_imports_are_flagged[from math import gcd]` | PASS | 0.000 |
| `test_forbidden_imports_are_flagged[import sympy]` | PASS | 0.000 |
| `test_forbidden_imports_are_flagged[import gmpy2]` | PASS | 0.000 |
| `test_forbidden_imports_are_flagged[import math as m]` | PASS | 0.000 |
| `test_forbidden_imports_are_flagged[from hashlib import sha256 as sha]` | PASS | 0.000 |
| `test_forbidden_imports_are_flagged[import os, hashlib]` | PASS | 0.000 |
| `test_additional_forbidden_module_roots_are_flagged[Cryptodome]` | PASS | 0.000 |
| `test_additional_forbidden_module_roots_are_flagged[_hashlib]` | PASS | 0.000 |
| `test_additional_forbidden_module_roots_are_flagged[_sha256]` | PASS | 0.000 |
| `test_additional_forbidden_module_roots_are_flagged[_md5]` | PASS | 0.000 |
| `test_additional_forbidden_module_roots_are_flagged[_blake2]` | PASS | 0.000 |
| `test_additional_forbidden_module_roots_are_flagged[_random]` | PASS | 0.000 |
| `test_additional_forbidden_module_roots_are_flagged[ssl]` | PASS | 0.000 |
| `test_additional_forbidden_module_roots_are_flagged[nacl]` | PASS | 0.000 |
| `test_additional_forbidden_module_roots_are_flagged[rsa]` | PASS | 0.000 |
| `test_additional_forbidden_module_roots_are_flagged[ecdsa]` | PASS | 0.000 |
| `test_additional_forbidden_module_roots_are_flagged[pyaes]` | PASS | 0.000 |
| `test_additional_forbidden_module_roots_are_flagged[passlib]` | PASS | 0.000 |
| `test_additional_forbidden_module_roots_are_flagged[ctypes]` | PASS | 0.000 |
| `test_additional_forbidden_module_roots_are_flagged[subprocess]` | PASS | 0.000 |
| `test_additional_forbidden_module_roots_are_flagged[decimal]` | PASS | 0.000 |
| `test_additional_forbidden_module_roots_are_flagged[numpy]` | PASS | 0.000 |
| `test_additional_forbidden_module_roots_are_flagged[cmath]` | PASS | 0.000 |
| `test_additional_forbidden_module_roots_are_flagged[fractions]` | PASS | 0.000 |
| `test_additional_forbidden_module_roots_are_flagged[operator]` | PASS | 0.000 |
| `test_additional_forbidden_from_imports_are_flagged[from Cryptodome.Cipher import AES]` | PASS | 0.000 |
| `test_additional_forbidden_from_imports_are_flagged[from _hashlib import openssl_sha256]` | PASS | 0.000 |
| `test_additional_forbidden_from_imports_are_flagged[from rsa import sign]` | PASS | 0.000 |
| `test_additional_forbidden_from_imports_are_flagged[from operator import pow as p]` | PASS | 0.000 |
| `test_allowed_imports_are_not_flagged[import secrets]` | PASS | 0.000 |
| `test_allowed_imports_are_not_flagged[import os]` | PASS | 0.000 |
| `test_allowed_imports_are_not_flagged[import os.path]` | PASS | 0.000 |
| `test_allowed_imports_are_not_flagged[from os import urandom]` | PASS | 0.000 |
| `test_allowed_imports_are_not_flagged[import struct]` | PASS | 0.000 |
| `test_allowed_imports_are_not_flagged[import argparse]` | PASS | 0.000 |
| `test_allowed_imports_are_not_flagged[import sys]` | PASS | 0.000 |
| `test_allowed_imports_are_not_flagged[import typing]` | PASS | 0.000 |
| `test_allowed_imports_are_not_flagged[from __future__ import annotations]` | PASS | 0.000 |
| `test_allowed_imports_are_not_flagged[from .gf256 import gf_mul]` | PASS | 0.000 |
| `test_allowed_imports_are_not_flagged[from . import aes]` | PASS | 0.000 |
| `test_allowed_imports_are_not_flagged[import cse242crypto]` | PASS | 0.000 |
| `test_pow_forms_are_flagged[result = pow(base, exp, mod)]` | PASS | 0.000 |
| `test_pow_forms_are_flagged[result = pow(base, exp)]` | PASS | 0.000 |
| `test_pow_forms_are_flagged[result = pow(base, -1, mod)]` | PASS | 0.000 |
| `test_pow_forms_are_flagged[from builtins import pow as p\nresult = p(base, exp, mod)]` | PASS | 0.000 |
| `test_pow_forms_are_flagged[import builtins as b\nresult = b.pow(base, exp, mod)]` | PASS | 0.000 |
| `test_pow_forms_are_flagged[f = pow]` | PASS | 0.000 |
| `test_dunder_pow_attribute_is_flagged[result = int.__pow__(a, e, m)]` | PASS | 0.000 |
| `test_dunder_pow_attribute_is_flagged[result = a.__pow__(e, m)]` | PASS | 0.000 |
| `test_dunder_pow_attribute_is_flagged[f = int.__pow__]` | PASS | 0.000 |
| `test_math_gcd_forms_are_flagged[import math\nresult = math.gcd(a, b)]` | PASS | 0.000 |
| `test_math_gcd_forms_are_flagged[import math as m\nresult = m.gcd(a, b)]` | PASS | 0.000 |
| `test_math_gcd_forms_are_flagged[from math import gcd as g\nresult = g(a, b)]` | PASS | 0.000 |
| `test_math_gcd_forms_are_flagged[from math import gcd\nresult = gcd(a, b)]` | PASS | 0.000 |
| `test_random_usage_is_flagged[import random\nx = random.randrange(10)]` | PASS | 0.000 |
| `test_random_usage_is_flagged[from random import randint\nx = randint(1, 10)]` | PASS | 0.000 |
| `test_eval_exec_compile_are_flagged[result = eval('1 + 1')]` | PASS | 0.000 |
| `test_eval_exec_compile_are_flagged[result = exec('x = 1')]` | PASS | 0.000 |
| `test_eval_exec_compile_are_flagged[result = compile('1', '<x>', 'eval')]` | PASS | 0.000 |
| `test_eval_exec_compile_are_flagged[import builtins as b\nresult = b.eval('1 + 1')]` | PASS | 0.000 |
| `test_eval_exec_compile_are_flagged[from builtins import compile as c\nresult = c('1', '<x>', 'eval')]` | PASS | 0.000 |
| `test_eval_exec_compile_are_flagged[f = eval]` | PASS | 0.000 |
| `test_constant_forbidden_dynamic_imports_are_flagged[module = __import__("hashlib")]` | PASS | 0.000 |
| `test_constant_forbidden_dynamic_imports_are_flagged[import importlib\nmodule = importlib.import_module("hashlib")]` | PASS | 0.000 |
| `test_constant_forbidden_dynamic_imports_are_flagged[import importlib\nmodule = importlib.__import__("hashlib")]` | PASS | 0.000 |
| `test_constant_forbidden_dynamic_imports_are_flagged[import builtins\nmodule = builtins.__import__("hashlib")]` | PASS | 0.000 |
| `test_constant_forbidden_dynamic_imports_are_flagged[from importlib import import_module as load\nmodule = load("Crypto.Cipher.AES")]` | PASS | 0.000 |
| `test_nonconstant_dynamic_imports_are_flagged[module = __import__(name)]` | PASS | 0.000 |
| `test_nonconstant_dynamic_imports_are_flagged[module = __import__()]` | PASS | 0.000 |
| `test_nonconstant_dynamic_imports_are_flagged[import importlib\nmodule = importlib.import_module(name)]` | PASS | 0.000 |
| `test_nonconstant_dynamic_imports_are_flagged[import importlib\nmodule = importlib.import_module()]` | PASS | 0.000 |
| `test_nonconstant_dynamic_imports_are_flagged[from importlib import import_module as load\nmodule = load(name)]` | PASS | 0.000 |
| `test_nonconstant_dynamic_imports_are_flagged[import builtins\nmodule = builtins.__import__(name)]` | PASS | 0.000 |
| `test_constant_allowed_dynamic_imports_are_not_flagged[module = __import__("os")]` | PASS | 0.000 |
| `test_constant_allowed_dynamic_imports_are_not_flagged[import importlib\nmodule = importlib.import_module("os")]` | PASS | 0.000 |
| `test_constant_allowed_dynamic_imports_are_not_flagged[import importlib\nmodule = importlib.import_module(name="os")]` | PASS | 0.000 |
| `test_forbidden_builtins_lookups_are_flagged[import builtins\nx = getattr(builtins, 'pow')]` | PASS | 0.000 |
| `test_forbidden_builtins_lookups_are_flagged[x = getattr(__builtins__, 'eval')]` | PASS | 0.000 |
| `test_forbidden_builtins_lookups_are_flagged[x = __builtins__['pow']]` | PASS | 0.000 |
| `test_forbidden_builtins_lookups_are_flagged[import builtins\nx = vars(builtins)['exec']]` | PASS | 0.000 |
| `test_forbidden_builtins_lookups_are_flagged[import builtins\nx = builtins.__dict__['compile']]` | PASS | 0.000 |
| `test_forbidden_builtins_lookups_are_flagged[import builtins as b\nx = getattr(b, '__import__')]` | PASS | 0.000 |
| `test_forbidden_builtins_lookups_are_flagged[x = __builtins__.__dict__['pow']]` | PASS | 0.000 |
| `test_forbidden_builtins_lookups_are_flagged[x = vars(__builtins__)['eval']]` | PASS | 0.000 |
| `test_forbidden_builtins_lookups_are_flagged[x = __builtins__['__import__']]` | PASS | 0.000 |
| `test_allowed_builtins_lookups_are_not_flagged[import builtins\nx = getattr(builtins, 'len')]` | PASS | 0.000 |
| `test_allowed_builtins_lookups_are_not_flagged[import builtins\nx = getattr(builtins, 'gcd')]` | PASS | 0.000 |
| `test_allowed_builtins_lookups_are_not_flagged[x = __builtins__['len']]` | PASS | 0.000 |
| `test_allowed_builtins_lookups_are_not_flagged[x = getattr(obj, 'pow')]` | PASS | 0.000 |
| `test_allowed_builtins_lookups_are_not_flagged[x = vars(obj)['pow']]` | PASS | 0.000 |
| `test_allowed_builtins_lookups_are_not_flagged[x = obj.__dict__['pow']]` | PASS | 0.000 |
| `test_literal_256_entry_tables_are_flagged[aes.py-list]` | PASS | 0.001 |
| `test_literal_256_entry_tables_are_flagged[aes.py-tuple]` | PASS | 0.001 |
| `test_literal_256_entry_tables_are_flagged[aes.py-bytes]` | PASS | 0.000 |
| `test_literal_256_entry_tables_are_flagged[gf256.py-list]` | PASS | 0.001 |
| `test_literal_256_entry_tables_are_flagged[gf256.py-tuple]` | PASS | 0.001 |
| `test_literal_256_entry_tables_are_flagged[gf256.py-bytes]` | PASS | 0.000 |
| `test_literal_256_entry_tables_are_flagged[sbox.py-list]` | PASS | 0.001 |
| `test_literal_256_entry_tables_are_flagged[sbox.py-tuple]` | PASS | 0.001 |
| `test_literal_256_entry_tables_are_flagged[sbox.py-bytes]` | PASS | 0.000 |
| `test_literal_256_entry_tables_are_flagged[tables.py-list]` | PASS | 0.001 |
| `test_literal_256_entry_tables_are_flagged[tables.py-tuple]` | PASS | 0.001 |
| `test_literal_256_entry_tables_are_flagged[tables.py-bytes]` | PASS | 0.000 |
| `test_literal_256_entry_tables_are_flagged[numtheory.py-list]` | PASS | 0.001 |
| `test_literal_256_entry_tables_are_flagged[numtheory.py-tuple]` | PASS | 0.001 |
| `test_literal_256_entry_tables_are_flagged[numtheory.py-bytes]` | PASS | 0.000 |
| `test_nested_256_leaf_tables_are_flagged[16x16]` | PASS | 0.001 |
| `test_nested_256_leaf_tables_are_flagged[4x64]` | PASS | 0.001 |
| `test_255_leaf_nested_table_is_not_flagged` | PASS | 0.001 |
| `test_dict_with_256_values_is_flagged` | PASS | 0.002 |
| `test_dict_value_containing_256_leaf_table_is_flagged` | PASS | 0.001 |
| `test_dict_with_255_values_is_not_flagged` | PASS | 0.002 |
| `test_list_concatenation_totaling_256_is_flagged` | PASS | 0.001 |
| `test_bytes_fromhex_256_is_flagged` | PASS | 0.000 |
| `test_bytes_fromhex_255_is_not_flagged` | PASS | 0.000 |
| `test_bytes_comprehension_256_is_flagged[generator]` | PASS | 0.000 |
| `test_bytes_comprehension_256_is_flagged[list-comprehension]` | PASS | 0.000 |
| `test_bytes_comprehension_255_is_not_flagged` | PASS | 0.000 |
| `test_255_entry_literal_is_not_flagged` | PASS | 0.001 |
| `test_computed_256_entry_table_is_allowed` | PASS | 0.000 |
| `test_bytes_range_256_is_allowed` | PASS | 0.000 |
| `test_scan_package_reports_filename_and_line` | PASS | 0.001 |
| `test_library_has_no_rule_violations` | PASS | 0.031 |

### `tests/test_sha256.py`

47 tests: 47 passed, 0 failed, 0 errors, 0 skipped, 4.66 s.

| Test | Result | Time (s) |
|---|---|---:|
| `test_v1_sha256_official_vectors[V1-SHA256-EMPTY]` | PASS | 0.000 |
| `test_v1_sha256_official_vectors[V1-SHA256-ABC]` | PASS | 0.000 |
| `test_v1_sha256_official_vectors[V1-SHA256-56BYTE]` | PASS | 0.001 |
| `test_v1_sha256_official_vectors[V1-SHA256-112BYTE]` | PASS | 0.001 |
| `test_v1_sha256_official_vectors[V1-SHA256-MILLION-A]` | PASS | 2.524 |
| `test_v1_sha256_empty_message_anchor` | PASS | 0.000 |
| `test_v2_random_1000_messages_match_hashlib` | PASS | 1.434 |
| `test_v2_incremental_random_chunks_match_hashlib` | PASS | 0.640 |
| `test_v3_incremental_update_matches_one_shot[1]` | PASS | 0.006 |
| `test_v3_incremental_update_matches_one_shot[7]` | PASS | 0.006 |
| `test_v3_incremental_update_matches_one_shot[31]` | PASS | 0.005 |
| `test_v3_incremental_update_matches_one_shot[63]` | PASS | 0.005 |
| `test_v3_incremental_update_matches_one_shot[64]` | PASS | 0.005 |
| `test_v3_incremental_update_matches_one_shot[65]` | PASS | 0.006 |
| `test_v3_incremental_update_matches_one_shot[127]` | PASS | 0.006 |
| `test_v3_incremental_update_matches_one_shot[128]` | PASS | 0.005 |
| `test_v3_digest_is_idempotent_and_does_not_consume_state` | PASS | 0.001 |
| `test_v3_update_after_digest_continues_from_the_same_state` | PASS | 0.001 |
| `test_v3_empty_update_is_a_no_op` | PASS | 0.000 |
| `test_v4_padding_boundary_lengths_match_hashlib[0]` | PASS | 0.000 |
| `test_v4_padding_boundary_lengths_match_hashlib[1]` | PASS | 0.000 |
| `test_v4_padding_boundary_lengths_match_hashlib[2]` | PASS | 0.000 |
| `test_v4_padding_boundary_lengths_match_hashlib[54]` | PASS | 0.000 |
| `test_v4_padding_boundary_lengths_match_hashlib[55]` | PASS | 0.000 |
| `test_v4_padding_boundary_lengths_match_hashlib[56]` | PASS | 0.001 |
| `test_v4_padding_boundary_lengths_match_hashlib[57]` | PASS | 0.001 |
| `test_v4_padding_boundary_lengths_match_hashlib[63]` | PASS | 0.001 |
| `test_v4_padding_boundary_lengths_match_hashlib[64]` | PASS | 0.001 |
| `test_v4_padding_boundary_lengths_match_hashlib[65]` | PASS | 0.001 |
| `test_v4_padding_boundary_lengths_match_hashlib[118]` | PASS | 0.001 |
| `test_v4_padding_boundary_lengths_match_hashlib[119]` | PASS | 0.001 |
| `test_v4_padding_boundary_lengths_match_hashlib[120]` | PASS | 0.001 |
| `test_v4_padding_boundary_lengths_match_hashlib[127]` | PASS | 0.001 |
| `test_v4_padding_boundary_lengths_match_hashlib[128]` | PASS | 0.001 |
| `test_v4_padding_boundary_lengths_match_hashlib[129]` | PASS | 0.001 |
| `test_v4_digest_is_always_32_bytes` | PASS | 0.004 |
| `test_v4_accepts_bytes_like_without_mutating_input` | PASS | 0.001 |
| `test_v4_sha256_rejects_non_bytes_like[abc]` | PASS | 0.000 |
| `test_v4_sha256_rejects_non_bytes_like[123]` | PASS | 0.000 |
| `test_v4_sha256_rejects_non_bytes_like[None]` | PASS | 0.000 |
| `test_v4_sha256_rejects_non_bytes_like[value3]` | PASS | 0.000 |
| `test_v4_sha256_rejects_non_bytes_like[value4]` | PASS | 0.000 |
| `test_v4_incremental_update_rejects_non_bytes_like[abc]` | PASS | 0.000 |
| `test_v4_incremental_update_rejects_non_bytes_like[123]` | PASS | 0.000 |
| `test_v4_incremental_update_rejects_non_bytes_like[None]` | PASS | 0.000 |
| `test_v4_incremental_update_rejects_non_bytes_like[value3]` | PASS | 0.000 |
| `test_v4_incremental_update_rejects_non_bytes_like[value4]` | PASS | 0.000 |

## Official vectors in `tests/vectors.py`

The rows below are read from `tests/vectors.py`; the script never duplicates their values by hand. The consuming test file is the file that iterates `VECTORS` for that module. The `Result` column is the outcome of that test file in the run above (`PASS` when the file had no failure or error), not a separate per-vector assertion.

| ID | Module | Source | Description | Consumed by | Result |
|---|---|---|---|---|---|
| `V1-NT-EGCD-240-46` | numtheory | AGENTS.md section 5; elementary extended-Euclid identity | egcd(240,46) = (2,-9,47), with 240*(-9)+46*47 = 2 | `tests/test_numtheory.py` | PASS |
| `V1-NT-MODINV-3-11` | numtheory | AGENTS.md section 5; elementary modular inverse | modinv(3,11) = 4 because 3*4 = 12 = 1 (mod 11) | `tests/test_numtheory.py` | PASS |
| `V1-NT-MODEXP-4-13-497` | numtheory | AGENTS.md section 5; square-and-multiply example | modexp(4,13,497) = 445 | `tests/test_numtheory.py` | PASS |
| `V1-NT-CRT-2-3-2` | numtheory | AGENTS.md section 5; classic CRT example | CRT residues (2,3,2) modulo (3,5,7) = 23 | `tests/test_numtheory.py` | PASS |
| `V1-NT-PRIMES` | numtheory | AGENTS.md section 5; known primes and Mersenne primes | small primes and the Mersenne primes 2^61-1 and 2^127-1 | `tests/test_numtheory.py` | PASS |
| `V1-NT-COMPOSITES` | numtheory | AGENTS.md section 5; composites and edge values | non-prime edge values and small composites | `tests/test_numtheory.py` | PASS |
| `V1-NT-CARMICHAEL` | numtheory | AGENTS.md section 5; known Carmichael numbers | Carmichael numbers must be rejected by Miller-Rabin | `tests/test_numtheory.py` | PASS |
| `V1-NT-STRONG-PSEUDOPRIMES` | numtheory | AGENTS.md section 5; strong pseudoprimes to base 2 | strong pseudoprimes must be rejected by random-base Miller-Rabin | `tests/test_numtheory.py` | PASS |
| `V1-GF-MUL-57-83` | gf256 | FIPS 197 Section 4.2.1, example {57}*{83}={c1} | gf_mul(0x57, 0x83) = 0xc1 | `tests/test_gf256.py` | PASS |
| `V1-GF-MUL-57-13` | gf256 | FIPS 197 Section 4.2.1, example {57}*{13}={fe} | gf_mul(0x57, 0x13) = 0xfe | `tests/test_gf256.py` | PASS |
| `V1-GF-INV` | gf256 | FIPS 197 Section 4.2 and Figure 7 (inverse used by the S-box) | gf_inv(0)=0, gf_inv(1)=1, gf_inv(2)=0x8d, gf_inv(0x53)=0xca | `tests/test_gf256.py` | PASS |
| `V1-AES-SBOX` | aes | FIPS 197 Figure 7 (S-box) | S-box sanity anchors S[00]=63, S[01]=7c, S[53]=ed, S[ff]=16 | `tests/test_aes.py` | PASS |
| `V1-AES-APP-B` | aes | FIPS 197 Appendix B (AES-128 cipher example) | encrypt 3243f6a8...0734 under 2b7e1516...4f3c | `tests/test_aes.py` | PASS |
| `V1-AES-APP-C1` | aes | FIPS 197 Appendix C.1 (AES-128 cipher example) | encrypt 00112233...eeff under 00010203...0e0f | `tests/test_aes.py` | PASS |
| `V1-AES-EXPAND-A1` | aes | FIPS 197 Appendix A.1 (AES-128 key expansion) | 11 round keys; words 40..43 are d014f9a8 c9ee2589 e13f0cc8 b6630ca6 | `tests/test_aes.py` | PASS |
| `V1-CBC-SP800-38A-F2` | modes | NIST SP 800-38A Appendix F.2.1/F.2.2 (CBC-AES128) | four-block CBC-AES128 encrypt/decrypt vector with no padding | `tests/test_modes.py` | PASS |
| `V1-CTR-SP800-38A-F5` | modes | NIST SP 800-38A Appendix F.5.1/F.5.2 (CTR-AES128) | four-block CTR-AES128 encrypt/decrypt vector | `tests/test_modes.py` | PASS |
| `V1-PKCS7-RFC5652` | modes | RFC 5652 Section 6.3 (padding definition; derived examples) | PKCS#7 block size 16: empty, 3-byte and 16-byte inputs | `tests/test_modes.py` | PASS |
| `V1-SHA256-EMPTY` | sha256 | FIPS 180-4 / NIST SHA-256 example set (empty message) | SHA-256 of the empty message | `tests/test_sha256.py` | PASS |
| `V1-SHA256-ABC` | sha256 | FIPS 180-4 Appendix B, Example 1 (one-block message 'abc') | SHA-256 of the ASCII string 'abc' | `tests/test_sha256.py` | PASS |
| `V1-SHA256-56BYTE` | sha256 | FIPS 180-4 / NIST SHA-256 two-block example message | SHA-256 of the 56-byte message 'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq' | `tests/test_sha256.py` | PASS |
| `V1-SHA256-112BYTE` | sha256 | FIPS 180-4 Appendix B, Example 2 (two-block message) | SHA-256 of the 112-byte message beginning 'abcdefghbcdefghi' and ending 'mnopqrstnopqrstu' | `tests/test_sha256.py` | PASS |
| `V1-SHA256-MILLION-A` | sha256 | FIPS 180-4 / NIST SHA-256 example (1,000,000 repetitions of 'a') | SHA-256 of one million ASCII 'a' bytes | `tests/test_sha256.py` | PASS |
| `V1-HMAC-RFC4231-1` | mac | RFC 4231 Section 4.2, test case 1 | HMAC-SHA-256, 20-byte 0x0b key, 'Hi There' | `tests/test_hmac.py` | PASS |
| `V1-HMAC-RFC4231-2` | mac | RFC 4231 Section 4.3, test case 2 | HMAC-SHA-256, key 'Jefe', 'what do ya want for nothing?' | `tests/test_hmac.py` | PASS |
| `V1-HMAC-RFC4231-3` | mac | RFC 4231 Section 4.4, test case 3 | HMAC-SHA-256, 20-byte 0xaa key, 50-byte 0xdd message | `tests/test_hmac.py` | PASS |
| `V1-HMAC-RFC4231-4` | mac | RFC 4231 Section 4.5, test case 4 | HMAC-SHA-256, 25-byte sequential key, 50-byte 0xcd message | `tests/test_hmac.py` | PASS |
| `V1-HMAC-RFC4231-6` | mac | RFC 4231 Section 4.7, test case 6 | HMAC-SHA-256, 131-byte 0xaa key (larger than block size), 'Test Using Larger Than Block-Size Key - Hash Key First' | `tests/test_hmac.py` | PASS |
| `V1-HMAC-RFC4231-7` | mac | RFC 4231 Section 4.8, test case 7 | HMAC-SHA-256, 131-byte 0xaa key and a 152-byte message, both larger than the 64-byte block size | `tests/test_hmac.py` | PASS |
| `V1-RSA-TEXTBOOK-61-53-17` | rsa | AGENTS.md section 5; elementary textbook RSA example (p=61, q=53, e=17, d=2753), cross-checked with modular exponentiation | Textbook RSA raw encryption with n=3233: m=65 -> c=2790. The tests also check all 3233 messages and the lambda-form exponent 413 = 2753 mod lcm(60, 52) | `tests/test_rsa.py` | PASS |
| `V1-RSA-DIGESTINFO-SHA256` | rsa | RFC 8017 Section 9.2 step 1 and Appendix B.1 (DigestInfo DER for SHA-256, OID 2.16.840.1.101.3.4.2.1) | EMSA-PKCS1-v1_5 DigestInfo prefix for SHA-256: 19 bytes before the digest, tLen=51 and minimum modulus length k=62 bytes | `tests/test_rsa.py` | PASS |

Total vectors declared: **31**. Source documents declared: 8.

## CI

CI results are taken from GitHub Actions and are not generated by this script. Check the workflow run for the commit under test; do not copy a result into this file by hand.
