// ignore_for_file: non_constant_identifier_names

import 'dart:convert';
import 'dart:ffi' as ffi;
import 'dart:typed_data';
import 'package:ffi/ffi.dart';

import 'exceptions.dart';

@ffi.Native<ffi.Int32 Function(ffi.Pointer<ffi.Char>, ffi.Size)>()
external int mesh_chat_last_error(ffi.Pointer<ffi.Char> outBuf, int maxLen);

@ffi.Native<ffi.Void Function(ffi.Pointer<ffi.Uint8>, ffi.Size)>()
external void mesh_chat_buffer_free(ffi.Pointer<ffi.Uint8> buf, int len);

@ffi.Native<ffi.Void Function(ffi.Pointer<ffi.Uint8>, ffi.Size)>()
external void mesh_chat_secret_buffer_free(ffi.Pointer<ffi.Uint8> buf, int len);

// ---------------------------------------------------------------------------
// Device
// ---------------------------------------------------------------------------

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Uint64,
    ffi.Pointer<ffi.Pointer<ffi.Void>>,
  )
>()
external int mesh_chat_device_open_or_create(
  ffi.Pointer<ffi.Uint8> dbPathPtr,
  int dbPathLen,
  ffi.Pointer<ffi.Uint8> anchorPathPtr,
  int anchorPathLen,
  ffi.Pointer<ffi.Uint8> masterKeyPtr,
  int masterKeyLen,
  ffi.Pointer<ffi.Uint8> personaSeedPtr,
  int personaSeedLen,
  int issuedSeq,
  ffi.Pointer<ffi.Pointer<ffi.Void>> outHandle,
);

@ffi.Native<ffi.Void Function(ffi.Pointer<ffi.Void>)>()
external void mesh_chat_device_free(ffi.Pointer<ffi.Void> handle);

@ffi.Native<
  ffi.Int32 Function(ffi.Pointer<ffi.Void>, ffi.Pointer<ffi.Uint8>, ffi.Size)
>()
external int mesh_chat_device_persona_pk(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Uint8> outPk,
  int outPkLen,
);

@ffi.Native<
  ffi.Int32 Function(ffi.Pointer<ffi.Void>, ffi.Pointer<ffi.Uint8>, ffi.Size)
>()
external int mesh_chat_device_mls_pk(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Uint8> outPk,
  int outPkLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_device_create_key_package(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outBuf,
  ffi.Pointer<ffi.Size> outLen,
);

@ffi.Native<
  ffi.Int32 Function(ffi.Pointer<ffi.Void>, ffi.Pointer<ffi.Uint64>)
>()
external int mesh_chat_device_commit_seq(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Uint64> outSeq,
);

// ---------------------------------------------------------------------------
// Group
// ---------------------------------------------------------------------------

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Uint8,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Void>>,
  )
>()
external int mesh_chat_group_create(
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Uint8> groupIdPtr,
  int groupIdLen,
  int isOneToOne,
  ffi.Pointer<ffi.Uint8> rosterPksPtr,
  int rosterCount,
  ffi.Pointer<ffi.Pointer<ffi.Void>> outHandle,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Uint8,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Void>>,
  )
>()
external int mesh_chat_group_join_from_welcome(
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Uint8> welcomePtr,
  int welcomeLen,
  ffi.Pointer<ffi.Uint8> expectedGroupIdPtr,
  int expectedGroupIdLen,
  int isOneToOne,
  ffi.Pointer<ffi.Uint8> rosterPksPtr,
  int rosterCount,
  ffi.Pointer<ffi.Pointer<ffi.Void>> outHandle,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Uint8,
    ffi.Pointer<ffi.Pointer<ffi.Void>>,
  )
>()
external int mesh_chat_group_load(
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Uint8> groupIdPtr,
  int groupIdLen,
  int isOneToOne,
  ffi.Pointer<ffi.Pointer<ffi.Void>> outHandle,
);

@ffi.Native<ffi.Void Function(ffi.Pointer<ffi.Void>)>()
external void mesh_chat_group_free(ffi.Pointer<ffi.Void> handle);

@ffi.Native<
  ffi.Int32 Function(ffi.Pointer<ffi.Void>, ffi.Pointer<ffi.Uint64>)
>()
external int mesh_chat_group_epoch(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Uint64> outEpoch,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_group_id(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outBuf,
  ffi.Pointer<ffi.Size> outLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_group_export_secret(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Uint8> labelPtr,
  int labelLen,
  ffi.Pointer<ffi.Uint8> contextPtr,
  int contextLen,
  int keyLength,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outBuf,
  ffi.Pointer<ffi.Size> outLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_group_add_leaves(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Uint8> keyPackagesJsonPtr,
  int keyPackagesJsonLen,
  ffi.Pointer<ffi.Uint8> rosterPksPtr,
  int rosterCount,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_group_send_chat(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Uint8> textPtr,
  int textLen,
  ffi.Pointer<ffi.Uint8> parentsPtr,
  int parentsCount,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outFrameBuf,
  ffi.Pointer<ffi.Size> outFrameLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outEnvJsonBuf,
  ffi.Pointer<ffi.Size> outEnvJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_group_send_content(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Uint8> contentJsonPtr,
  int contentJsonLen,
  ffi.Pointer<ffi.Uint8> parentsPtr,
  int parentsCount,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outFrameBuf,
  ffi.Pointer<ffi.Size> outFrameLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outEnvJsonBuf,
  ffi.Pointer<ffi.Size> outEnvJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_group_receive_frame(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Uint8> framePtr,
  int frameLen,
  ffi.Pointer<ffi.Uint8> rosterPksPtr,
  int rosterCount,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outEventsJsonBuf,
  ffi.Pointer<ffi.Size> outEventsJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_group_archive_json(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
);

// ---------------------------------------------------------------------------
// QoL
// ---------------------------------------------------------------------------

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
  )
>()
external int mesh_chat_safety_number_compute(
  ffi.Pointer<ffi.Uint8> pkAPtr,
  int pkALen,
  ffi.Pointer<ffi.Uint8> pkBPtr,
  int pkBLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outNumericBuf,
  ffi.Pointer<ffi.Size> outNumericLen,
  ffi.Pointer<ffi.Uint8> outDigest,
  int outDigestLen,
);

@ffi.Native<ffi.Int32 Function(ffi.Pointer<ffi.Uint8>, ffi.Size)>()
external int mesh_chat_recovery_key_generate(
  ffi.Pointer<ffi.Uint8> outKey,
  int outKeyLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_recovery_key_to_base32(
  ffi.Pointer<ffi.Uint8> keyPtr,
  int keyLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outBuf,
  ffi.Pointer<ffi.Size> outLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
  )
>()
external int mesh_chat_recovery_key_from_base32(
  ffi.Pointer<ffi.Uint8> strPtr,
  int strLen,
  ffi.Pointer<ffi.Uint8> outKey,
  int outKeyLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_backup_export(
  ffi.Pointer<ffi.Uint8> keyPtr,
  int keyLen,
  ffi.Pointer<ffi.Uint8> personaSeedPtr,
  int personaSeedLen,
  ffi.Pointer<ffi.Uint8> archiveJsonPtr,
  int archiveJsonLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outBuf,
  ffi.Pointer<ffi.Size> outLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
  )
>()
external int mesh_chat_backup_restore(
  ffi.Pointer<ffi.Uint8> keyPtr,
  int keyLen,
  ffi.Pointer<ffi.Uint8> blobPtr,
  int blobLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
  ffi.Pointer<ffi.Uint8> outPersonaSeed,
  int outPersonaSeedLen,
  ffi.Pointer<ffi.Uint8> outHasPersonaSeed,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_contacts_load_json(
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(ffi.Pointer<ffi.Void>, ffi.Pointer<ffi.Uint8>, ffi.Size)
>()
external int mesh_chat_contacts_save_json(
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Uint8> jsonPtr,
  int jsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_contacts_export_vcard(
  ffi.Pointer<ffi.Uint8> jsonPtr,
  int jsonLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outBuf,
  ffi.Pointer<ffi.Size> outLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_contacts_import_vcard(
  ffi.Pointer<ffi.Uint8> vcardPtr,
  int vcardLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_contacts_export_csv(
  ffi.Pointer<ffi.Uint8> jsonPtr,
  int jsonLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outBuf,
  ffi.Pointer<ffi.Size> outLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_contacts_import_csv(
  ffi.Pointer<ffi.Uint8> csvPtr,
  int csvLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
  )
>()
external int mesh_chat_draft_save(
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Uint8> groupIdPtr,
  int groupIdLen,
  ffi.Pointer<ffi.Uint8> textPtr,
  int textLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
    ffi.Pointer<ffi.Uint8>,
  )
>()
external int mesh_chat_draft_load(
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Uint8> groupIdPtr,
  int groupIdLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outBuf,
  ffi.Pointer<ffi.Size> outLen,
  ffi.Pointer<ffi.Uint8> outFound,
);

@ffi.Native<
  ffi.Int32 Function(ffi.Pointer<ffi.Void>, ffi.Pointer<ffi.Uint8>, ffi.Size)
>()
external int mesh_chat_draft_clear(
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Uint8> groupIdPtr,
  int groupIdLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Uint8,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Void>>,
  )
>()
external int mesh_chat_group_rejoin_from_welcome(
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Uint8> welcomePtr,
  int welcomeLen,
  ffi.Pointer<ffi.Uint8> expectedGroupIdPtr,
  int expectedGroupIdLen,
  int isOneToOne,
  ffi.Pointer<ffi.Uint8> rosterPksPtr,
  int rosterCount,
  ffi.Pointer<ffi.Pointer<ffi.Void>> outHandle,
);

@ffi.Native<ffi.Int32 Function(ffi.Pointer<ffi.Void>, ffi.Pointer<ffi.Uint8>)>()
external int mesh_chat_group_is_archived(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Uint8> outArchived,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_group_active_leaves_json(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_group_self_update_commit(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Uint8> rosterPksPtr,
  int rosterCount,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outFrameBuf,
  ffi.Pointer<ffi.Size> outFrameLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_group_commit_pending_proposals(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Uint8> rosterPksPtr,
  int rosterCount,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outFrameBuf,
  ffi.Pointer<ffi.Size> outFrameLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_group_leave(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outFrameBuf,
  ffi.Pointer<ffi.Size> outFrameLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_group_remove_persona(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Uint8> targetPersonaPkPtr,
  int targetPersonaPkLen,
  ffi.Pointer<ffi.Uint8> rosterPksPtr,
  int rosterCount,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outFrameBuf,
  ffi.Pointer<ffi.Size> outFrameLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_group_revoke_device(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Uint8> revJsonPtr,
  int revJsonLen,
  ffi.Pointer<ffi.Uint8> rosterPksPtr,
  int rosterCount,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outFrameBuf,
  ffi.Pointer<ffi.Size> outFrameLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_group_send_app_state(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Uint8> artifactJsonPtr,
  int artifactJsonLen,
  ffi.Pointer<ffi.Uint8> parentsPtr,
  int parentsCount,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outFrameBuf,
  ffi.Pointer<ffi.Size> outFrameLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outEnvJsonBuf,
  ffi.Pointer<ffi.Size> outEnvJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_group_app_artifacts_json(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_group_search_messages_json(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Uint8> queryPtr,
  int queryLen,
  int maxResults,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Uint64,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_device_revocation_sign(
  ffi.Pointer<ffi.Uint8> personaSeedPtr,
  int personaSeedLen,
  ffi.Pointer<ffi.Uint8> revokedDeviceMlsPkPtr,
  int revokedDeviceMlsPkLen,
  int revokedSeq,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
  )
>()
external int mesh_chat_device_record_revocation(
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Uint8> revJsonPtr,
  int revJsonLen,
  ffi.Pointer<ffi.Uint8> rosterPksPtr,
  int rosterCount,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_app_artifact_sign(
  ffi.Pointer<ffi.Uint8> authorSeedPtr,
  int authorSeedLen,
  ffi.Pointer<ffi.Uint8> groupIdPtr,
  int groupIdLen,
  ffi.Pointer<ffi.Uint8> namespacePtr,
  int namespaceLen,
  ffi.Pointer<ffi.Uint8> payloadPtr,
  int payloadLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(ffi.Pointer<ffi.Void>, ffi.Pointer<ffi.Uint8>, ffi.Size)
>()
external int mesh_chat_contacts_upsert_json(
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Uint8> profileJsonPtr,
  int profileJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(ffi.Pointer<ffi.Void>, ffi.Pointer<ffi.Uint8>, ffi.Size)
>()
external int mesh_chat_contacts_merge_imported_json(
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Uint8> profileJsonPtr,
  int profileJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
  )
>()
external int mesh_chat_contacts_remove(
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Uint8> personaPkPtr,
  int personaPkLen,
  ffi.Pointer<ffi.Uint8> outRemoved,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Uint8,
    ffi.Pointer<ffi.Uint8>,
  )
>()
external int mesh_chat_contacts_set_trust_level(
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Uint8> personaPkPtr,
  int personaPkLen,
  int trustLevelU8,
  ffi.Pointer<ffi.Uint8> outUpdated,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_prefs_load_json(
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(ffi.Pointer<ffi.Void>, ffi.Pointer<ffi.Uint8>, ffi.Size)
>()
external int mesh_chat_prefs_save_json(
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Uint8> jsonPtr,
  int jsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_presence_encode(
  ffi.Pointer<ffi.Uint8> jsonPtr,
  int jsonLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outBuf,
  ffi.Pointer<ffi.Size> outLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_presence_decode(
  ffi.Pointer<ffi.Uint8> bytesPtr,
  int bytesLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_blob_encode(
  ffi.Pointer<ffi.Uint8> plaintextPtr,
  int plaintextLen,
  ffi.Pointer<ffi.Uint8> mimePtr,
  int mimeLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outPtrCborBuf,
  ffi.Pointer<ffi.Size> outPtrCborLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outCtBuf,
  ffi.Pointer<ffi.Size> outCtLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_blob_pointer_inspect(
  ffi.Pointer<ffi.Uint8> ptrCborPtr,
  int ptrCborLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Uint64,
    ffi.Uint64,
    ffi.Uint64,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_blob_serve_range(
  ffi.Pointer<ffi.Uint8> ctPtr,
  int ctLen,
  ffi.Pointer<ffi.Uint8> blobHashPtr,
  int blobHashLen,
  int totalPlaintextBytes,
  int startChunk,
  int chunkCount,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outBaoBuf,
  ffi.Pointer<ffi.Size> outBaoLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Uint64,
    ffi.Uint64,
    ffi.Uint64,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_blob_serve_range_from_file(
  ffi.Pointer<ffi.Uint8> pathPtr,
  int pathLen,
  ffi.Pointer<ffi.Uint8> blobHashPtr,
  int blobHashLen,
  int totalPlaintextBytes,
  int startChunk,
  int chunkCount,
  ffi.Pointer<ffi.Uint8> outboardPathPtr,
  int outboardPathLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outBaoBuf,
  ffi.Pointer<ffi.Size> outBaoLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Void>>,
  )
>()
external int mesh_chat_blob_puller_start(
  ffi.Pointer<ffi.Uint8> ptrCborPtr,
  int ptrCborLen,
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Uint8> chunkDirPtr,
  int chunkDirLen,
  ffi.Pointer<ffi.Pointer<ffi.Void>> outHandle,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Void>>,
  )
>()
external int mesh_chat_blob_puller_resume(
  ffi.Pointer<ffi.Uint8> ptrCborPtr,
  int ptrCborLen,
  ffi.Pointer<ffi.Uint8> checkpointPtr,
  int checkpointLen,
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Uint8> chunkDirPtr,
  int chunkDirLen,
  ffi.Pointer<ffi.Pointer<ffi.Void>> outHandle,
);

@ffi.Native<ffi.Void Function(ffi.Pointer<ffi.Void>)>()
external void mesh_chat_blob_puller_free(ffi.Pointer<ffi.Void> handle);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint64>,
    ffi.Pointer<ffi.Uint64>,
    ffi.Pointer<ffi.Uint8>,
  )
>()
external int mesh_chat_blob_puller_status(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Uint64> outReceived,
  ffi.Pointer<ffi.Uint64> outTotal,
  ffi.Pointer<ffi.Uint8> outIsComplete,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Size,
    ffi.Uint64,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_blob_puller_next_requests(
  ffi.Pointer<ffi.Void> handle,
  int maxBatch,
  int maxChunksPerRange,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Void>,
    ffi.Uint64,
    ffi.Uint64,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
  )
>()
external int mesh_chat_blob_puller_ingest_range(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Void> deviceHandle,
  int startChunk,
  int chunkCount,
  ffi.Pointer<ffi.Uint8> baoPtr,
  int baoLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_blob_puller_save_progress(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outBuf,
  ffi.Pointer<ffi.Size> outLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_blob_puller_finish(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outPtBuf,
  ffi.Pointer<ffi.Size> outPtLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Void>,
    ffi.Uint64,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_group_import_history_bundle(
  ffi.Pointer<ffi.Void> groupHandle,
  ffi.Pointer<ffi.Void> deviceHandle,
  int personaJoinEpoch,
  ffi.Pointer<ffi.Uint8> bundlePtr,
  int bundleLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_mailbox_id(
  ffi.Pointer<ffi.Uint8> devicePkPtr,
  int devicePkLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outBuf,
  ffi.Pointer<ffi.Size> outLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_token_hash(
  ffi.Pointer<ffi.Uint8> tokenPtr,
  int tokenLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outBuf,
  ffi.Pointer<ffi.Size> outLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Uint64,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_auth_proof_sign(
  ffi.Pointer<ffi.Uint8> deviceSeedPtr,
  int deviceSeedLen,
  ffi.Pointer<ffi.Uint8> noncePtr,
  int nonceLen,
  ffi.Pointer<ffi.Uint8> originPtr,
  int originLen,
  int expiresAt,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outCborBuf,
  ffi.Pointer<ffi.Size> outCborLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_auth_proof_verify(
  ffi.Pointer<ffi.Uint8> cborPtr,
  int cborLen,
  ffi.Pointer<ffi.Uint8> expectedOriginPtr,
  int expectedOriginLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_contact_card_sign(
  ffi.Pointer<ffi.Uint8> personaSeedPtr,
  int personaSeedLen,
  ffi.Pointer<ffi.Uint8> devicePkPtr,
  int devicePkLen,
  ffi.Pointer<ffi.Uint8> reqJsonPtr,
  int reqJsonLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outCborBuf,
  ffi.Pointer<ffi.Size> outCborLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Uint64,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_contact_card_to_uri(
  ffi.Pointer<ffi.Uint8> cborPtr,
  int cborLen,
  int now,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outUriBuf,
  ffi.Pointer<ffi.Size> outUriLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Uint64,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_contact_card_from_uri(
  ffi.Pointer<ffi.Uint8> uriPtr,
  int uriLen,
  int now,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outCborBuf,
  ffi.Pointer<ffi.Size> outCborLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Uint64,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_contact_card_from_bytes(
  ffi.Pointer<ffi.Uint8> cborPtr,
  int cborLen,
  int now,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Uint64,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_verify_claimed_key_package(
  ffi.Pointer<ffi.Void> devicePtr,
  ffi.Pointer<ffi.Uint8> cardCborPtr,
  int cardCborLen,
  ffi.Pointer<ffi.Uint8> kpPtr,
  int kpLen,
  int now,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_post_frame_req_encode(
  ffi.Pointer<ffi.Uint8> metaJsonPtr,
  int metaJsonLen,
  ffi.Pointer<ffi.Uint8> framePtr,
  int frameLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outCborBuf,
  ffi.Pointer<ffi.Size> outCborLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_post_frame_req_decode(
  ffi.Pointer<ffi.Uint8> cborPtr,
  int cborLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outFrameBuf,
  ffi.Pointer<ffi.Size> outFrameLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_ws_client_msg_encode(
  ffi.Pointer<ffi.Uint8> jsonPtr,
  int jsonLen,
  ffi.Pointer<ffi.Uint8> authCborPtr,
  int authCborLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outCborBuf,
  ffi.Pointer<ffi.Size> outCborLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_ws_server_msg_decode(
  ffi.Pointer<ffi.Uint8> cborPtr,
  int cborLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outFrameBuf,
  ffi.Pointer<ffi.Size> outFrameLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Uint64,
    ffi.Uint32,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
  )
>()
external int mesh_chat_device_outbox_register(
  ffi.Pointer<ffi.Void> devicePtr,
  int outboxSeq,
  int frameClass,
  ffi.Pointer<ffi.Uint8> frameIdPtr,
  int frameIdLen,
  ffi.Pointer<ffi.Uint8> destsJsonPtr,
  int destsJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Uint64,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Uint64,
    ffi.Pointer<ffi.Uint8>,
  )
>()
external int mesh_chat_device_outbox_on_enqueued(
  ffi.Pointer<ffi.Void> devicePtr,
  int outboxSeq,
  ffi.Pointer<ffi.Uint8> mboxPtr,
  int mboxLen,
  ffi.Pointer<ffi.Uint8> bootIdPtr,
  int bootIdLen,
  int relaySeq,
  ffi.Pointer<ffi.Uint8> outRetired,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Uint64,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
  )
>()
external int mesh_chat_device_outbox_confirm_delivered(
  ffi.Pointer<ffi.Void> devicePtr,
  int outboxSeq,
  ffi.Pointer<ffi.Uint8> mboxPtr,
  int mboxLen,
  ffi.Pointer<ffi.Uint8> outRetired,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Uint64,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_device_outbox_on_cursor_expired(
  ffi.Pointer<ffi.Void> devicePtr,
  ffi.Pointer<ffi.Uint8> mboxPtr,
  int mboxLen,
  ffi.Pointer<ffi.Uint8> newBootIdPtr,
  int newBootIdLen,
  int oldestSeq,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_device_outbox_resume(
  ffi.Pointer<ffi.Void> devicePtr,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_device_outbox_unrouted(
  ffi.Pointer<ffi.Void> devicePtr,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_device_relay_cursor_get(
  ffi.Pointer<ffi.Void> devicePtr,
  ffi.Pointer<ffi.Uint8> mboxPtr,
  int mboxLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Uint64,
  )
>()
external int mesh_chat_device_relay_cursor_advance_expiry(
  ffi.Pointer<ffi.Void> devicePtr,
  ffi.Pointer<ffi.Uint8> mboxPtr,
  int mboxLen,
  ffi.Pointer<ffi.Uint8> bootIdPtr,
  int bootIdLen,
  int oldestSeq,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Uint64,
    ffi.Uint64,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_group_process_mailbox_frame(
  ffi.Pointer<ffi.Void> groupHandle,
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Uint8> mboxPtr,
  int mboxLen,
  ffi.Pointer<ffi.Uint8> bootIdPtr,
  int bootIdLen,
  int expectedNextSeq,
  int seq,
  ffi.Pointer<ffi.Uint8> framePtr,
  int frameLen,
  ffi.Pointer<ffi.Uint8> rosterPksPtr,
  int rosterCount,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Void>>,
  )
>()
external int mesh_chat_device_open_existing(
  ffi.Pointer<ffi.Uint8> dbPathPtr,
  int dbPathLen,
  ffi.Pointer<ffi.Uint8> anchorPathPtr,
  int anchorPathLen,
  ffi.Pointer<ffi.Uint8> masterKeyPtr,
  int masterKeyLen,
  ffi.Pointer<ffi.Pointer<ffi.Void>> outHandle,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Uint64,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_device_sign_auth_proof(
  ffi.Pointer<ffi.Void> devicePtr,
  ffi.Pointer<ffi.Uint8> noncePtr,
  int nonceLen,
  ffi.Pointer<ffi.Uint8> originPtr,
  int originLen,
  int expiresAt,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outCborBuf,
  ffi.Pointer<ffi.Size> outCborLen,
);

@ffi.Native<
  ffi.Int32 Function(ffi.Pointer<ffi.Void>, ffi.Pointer<ffi.Pointer<ffi.Void>>)
>()
external int mesh_chat_backfill_exporter_from_device(
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Pointer<ffi.Void>> outHandle,
);

@ffi.Native<ffi.Void Function(ffi.Pointer<ffi.Void>)>()
external void mesh_chat_backfill_exporter_free(ffi.Pointer<ffi.Void> handle);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Uint8,
    ffi.Uint64,
  )
>()
external int mesh_chat_backfill_exporter_set_group_opt_in(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Uint8> groupIdPtr,
  int groupIdLen,
  int enabled,
  int historyFromEpoch,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint64>,
  )
>()
external int mesh_chat_backfill_exporter_push_group_archive(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Void> groupHandle,
  ffi.Pointer<ffi.Uint64> outPushed,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Uint64,
    ffi.Uint64,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_backfill_exporter_serve_request(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Void> groupHandle,
  ffi.Pointer<ffi.Uint8> reqPtr,
  int reqLen,
  ffi.Pointer<ffi.Uint8> rosterPksPtr,
  int rosterCount,
  int now,
  int offerTtlSecs,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outOfferBuf,
  ffi.Pointer<ffi.Size> outOfferLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Uint64,
    ffi.Uint64,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_backfill_exporter_serve_range(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Uint8> blobHashPtr,
  int blobHashLen,
  int startChunk,
  int chunkCount,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outBaoBuf,
  ffi.Pointer<ffi.Size> outBaoLen,
);

@ffi.Native<
  ffi.Int32 Function(ffi.Pointer<ffi.Void>, ffi.Pointer<ffi.Uint8>, ffi.Size)
>()
external int mesh_chat_backfill_exporter_complete_offer(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Uint8> blobHashPtr,
  int blobHashLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Void>,
    ffi.Uint64,
    ffi.Pointer<ffi.Uint64>,
  )
>()
external int mesh_chat_backfill_exporter_prune_expired(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Void> deviceHandle,
  int now,
  ffi.Pointer<ffi.Uint64> outPruned,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Uint64,
    ffi.Uint64,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Void>>,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_backfill_request_create_for_device(
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Uint8> groupIdPtr,
  int groupIdLen,
  int d2JoinEpoch,
  int expiresAt,
  ffi.Pointer<ffi.Uint8> cursorPtr,
  int cursorLen,
  ffi.Pointer<ffi.Pointer<ffi.Void>> outHandle,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outReqBuf,
  ffi.Pointer<ffi.Size> outReqLen,
);

@ffi.Native<ffi.Void Function(ffi.Pointer<ffi.Void>)>()
external void mesh_chat_backfill_request_free(ffi.Pointer<ffi.Void> handle);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Uint64,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_backfill_request_unseal_offer(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Uint8> offerPtr,
  int offerLen,
  int now,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outPtrCborBuf,
  ffi.Pointer<ffi.Size> outPtrCborLen,
);

/// Internal helpers for FFI error handling and buffer management.
@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
  )
>()
external int mesh_chat_p2p_delivery_id(
  ffi.Pointer<ffi.Uint8> groupIdPtr,
  int groupIdLen,
  ffi.Pointer<ffi.Uint8> framePtr,
  int frameLen,
  ffi.Pointer<ffi.Uint8> outDeliveryIdPtr,
  int outDeliveryIdLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_group_send_delivery_receipt(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Uint8> deliveryIdPtr,
  int deliveryIdLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outFrameBuf,
  ffi.Pointer<ffi.Size> outFrameLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Uint8,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_group_receive_p2p_frame(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Uint8> framePtr,
  int frameLen,
  ffi.Pointer<ffi.Uint8> rosterPksPtr,
  int rosterCount,
  int sendReceipts,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_control_verify_delivery_receipt(
  ffi.Pointer<ffi.Uint8> channelPtr,
  int channelLen,
  ffi.Pointer<ffi.Uint8> authorDevicePkPtr,
  int authorDevicePkLen,
  ffi.Pointer<ffi.Uint8> bodyPtr,
  int bodyLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_device_pending_receipt_obligations(
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
  )
>()
external int mesh_chat_device_acknowledge_receipt_sent(
  ffi.Pointer<ffi.Void> deviceHandle,
  ffi.Pointer<ffi.Uint8> groupIdPtr,
  int groupIdLen,
  ffi.Pointer<ffi.Uint8> deliveryIdPtr,
  int deliveryIdLen,
  ffi.Pointer<ffi.Uint8> outRemoved,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Uint64,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_persona_binding_sign(
  ffi.Pointer<ffi.Uint8> encounterSeedPtr,
  int encounterSeedLen,
  ffi.Pointer<ffi.Uint8> personaSeedPtr,
  int personaSeedLen,
  ffi.Pointer<ffi.Uint8> cardCborPtr,
  int cardCborLen,
  int expiresAt,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outBuf,
  ffi.Pointer<ffi.Size> outLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Uint64,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_persona_binding_verify_with_contact_card(
  ffi.Pointer<ffi.Uint8> bindingCborPtr,
  int bindingCborLen,
  ffi.Pointer<ffi.Uint8> expectedEncounterPkPtr,
  int expectedEncounterPkLen,
  ffi.Pointer<ffi.Uint8> cardCborPtr,
  int cardCborLen,
  int now,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Uint64,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_persona_binding_verify_for_persona(
  ffi.Pointer<ffi.Uint8> bindingCborPtr,
  int bindingCborLen,
  ffi.Pointer<ffi.Uint8> expectedEncounterPkPtr,
  int expectedEncounterPkLen,
  ffi.Pointer<ffi.Uint8> expectedPersonaPkPtr,
  int expectedPersonaPkLen,
  ffi.Pointer<ffi.Uint8> cardCborPtr,
  int cardCborLen,
  int now,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Uint32,
    ffi.Uint32,
    ffi.Uint32,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_master_key_wrap(
  ffi.Pointer<ffi.Uint8> masterKeyPtr,
  int masterKeyLen,
  ffi.Pointer<ffi.Uint8> passphrasePtr,
  int passphraseLen,
  int mCostKib,
  int tCost,
  int pCost,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outBuf,
  ffi.Pointer<ffi.Size> outLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
  )
>()
external int mesh_chat_master_key_unwrap(
  ffi.Pointer<ffi.Uint8> wrappedPtr,
  int wrappedLen,
  ffi.Pointer<ffi.Uint8> passphrasePtr,
  int passphraseLen,
  ffi.Pointer<ffi.Uint8> outKeyPtr,
  int outKeyLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_device_prepare_delegated_enrollment(
  ffi.Pointer<ffi.Uint8> dbPathPtr,
  int dbPathLen,
  ffi.Pointer<ffi.Uint8> anchorPathPtr,
  int anchorPathLen,
  ffi.Pointer<ffi.Uint8> masterKeyPtr,
  int masterKeyLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Uint64,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_device_authorization_sign(
  ffi.Pointer<ffi.Uint8> personaSeedPtr,
  int personaSeedLen,
  ffi.Pointer<ffi.Uint8> deviceMlsPkPtr,
  int deviceMlsPkLen,
  ffi.Pointer<ffi.Uint8> deviceNoncePtr,
  int deviceNonceLen,
  int issuedSeq,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outBuf,
  ffi.Pointer<ffi.Size> outLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Void>>,
  )
>()
external int mesh_chat_device_open_with_authorization(
  ffi.Pointer<ffi.Uint8> dbPathPtr,
  int dbPathLen,
  ffi.Pointer<ffi.Uint8> anchorPathPtr,
  int anchorPathLen,
  ffi.Pointer<ffi.Uint8> masterKeyPtr,
  int masterKeyLen,
  ffi.Pointer<ffi.Uint8> authCborPtr,
  int authCborLen,
  ffi.Pointer<ffi.Pointer<ffi.Void>> outHandle,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Uint64,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Uint64,
    ffi.Pointer<ffi.Uint8>,
  )
>()
external int mesh_chat_device_outbox_mark_forwarded(
  ffi.Pointer<ffi.Void> devicePtr,
  int outboxSeq,
  ffi.Pointer<ffi.Uint8> mboxPtr,
  int mboxLen,
  ffi.Pointer<ffi.Uint8> deliveryIdPtr,
  int deliveryIdLen,
  int now,
  ffi.Pointer<ffi.Uint8> outMarked,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_device_outbox_confirm_delivered_by_delivery_id(
  ffi.Pointer<ffi.Void> devicePtr,
  ffi.Pointer<ffi.Uint8> deliveryIdPtr,
  int deliveryIdLen,
  ffi.Pointer<ffi.Uint8> mboxPtr,
  int mboxLen,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Uint64,
    ffi.Uint64,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_device_outbox_expire_forwarded(
  ffi.Pointer<ffi.Void> devicePtr,
  int now,
  int maxAgeSecs,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_device_outbox_forwarded_destinations(
  ffi.Pointer<ffi.Void> devicePtr,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outJsonBuf,
  ffi.Pointer<ffi.Size> outJsonLen,
);

abstract final class MeshChatBindings {
  static const int ok = 0;
  static const int errPanic = -1;
  static const int errInvalidArg = -2;
  static const int errStorage = -3;
  static const int errProtocol = -4;
  static const int errAuth = -5;
  static const int errQol = -6;
  static const int errNotFound = -7;
  static const int errTooLarge = -8;
  static const int errInternal = -9;
  static const int errPoisoned = -10;
  static const int errRetryable = -11;

  static final ffi.Pointer<ffi.NativeFinalizerFunction> deviceFreePtr =
      ffi.Native.addressOf<
        ffi.NativeFunction<ffi.Void Function(ffi.Pointer<ffi.Void>)>
      >(mesh_chat_device_free);

  static final ffi.Pointer<ffi.NativeFinalizerFunction> groupFreePtr =
      ffi.Native.addressOf<
        ffi.NativeFunction<ffi.Void Function(ffi.Pointer<ffi.Void>)>
      >(mesh_chat_group_free);

  static final ffi.Pointer<ffi.NativeFinalizerFunction> blobPullerFreePtr =
      ffi.Native.addressOf<
        ffi.NativeFunction<ffi.Void Function(ffi.Pointer<ffi.Void>)>
      >(mesh_chat_blob_puller_free);

  static final ffi.Pointer<ffi.NativeFinalizerFunction>
  backfillExporterFreePtr =
      ffi.Native.addressOf<
        ffi.NativeFunction<ffi.Void Function(ffi.Pointer<ffi.Void>)>
      >(mesh_chat_backfill_exporter_free);

  static final ffi.Pointer<ffi.NativeFinalizerFunction> backfillRequestFreePtr =
      ffi.Native.addressOf<
        ffi.NativeFunction<ffi.Void Function(ffi.Pointer<ffi.Void>)>
      >(mesh_chat_backfill_request_free);

  static String readLastError() {
    return using((Arena arena) {
      const maxLen = 1024;
      final buf = arena<ffi.Char>(maxLen);
      final rc = mesh_chat_last_error(buf, maxLen);
      if (rc != ok) {
        return '';
      }
      return buf.cast<Utf8>().toDartString();
    });
  }

  static void checkResult(int code, String context) {
    if (code == ok) return;
    final detail = readLastError();
    final msg = detail.isEmpty ? context : '$context: $detail';
    switch (code) {
      case errPanic:
        throw NativePanicException(msg);
      case errPoisoned:
        throw PoisonedHandleException(msg);
      case errInvalidArg:
        throw InvalidArgumentsException(msg);
      case errStorage:
        throw StorageException(msg);
      case errProtocol:
        throw ProtocolException(msg);
      case errRetryable:
        throw RetryableProtocolException(msg);
      case errAuth:
        throw AuthException(msg);
      case errQol:
        throw QolException(msg);
      case errNotFound:
        throw NotFoundException(msg);
      case errTooLarge:
        throw TooLargeException(msg);
      case errInternal:
      default:
        throw GenericMeshChatException(msg);
    }
  }

  static Uint8List takeOwnedBytes(
    ffi.Pointer<ffi.Uint8> ptr,
    int len, {
    bool secret = false,
  }) {
    if (ptr == ffi.nullptr) {
      return Uint8List(0);
    }
    try {
      return Uint8List.fromList(ptr.asTypedList(len));
    } finally {
      if (secret) {
        mesh_chat_secret_buffer_free(ptr, len);
      } else {
        mesh_chat_buffer_free(ptr, len);
      }
    }
  }

  static String takeOwnedUtf8(
    ffi.Pointer<ffi.Uint8> ptr,
    int len, {
    bool secret = false,
  }) {
    final bytes = takeOwnedBytes(ptr, len, secret: secret);
    try {
      return utf8.decode(bytes);
    } finally {
      if (secret && bytes.isNotEmpty) {
        bytes.fillRange(0, bytes.length, 0);
      }
    }
  }

  static ffi.Pointer<ffi.Uint8> copyBytesToArena(Arena arena, Uint8List bytes) {
    if (bytes.isEmpty) {
      return ffi.nullptr;
    }
    final ptr = arena<ffi.Uint8>(bytes.length);
    ptr.asTypedList(bytes.length).setAll(0, bytes);
    return ptr;
  }

  static ffi.Pointer<ffi.Uint8> copyKeyList32ToArena(
    Arena arena,
    List<Uint8List> keys, {
    required String label,
  }) {
    if (keys.isEmpty) {
      return ffi.nullptr;
    }
    final total = keys.length * 32;
    final ptr = arena<ffi.Uint8>(total);
    final view = ptr.asTypedList(total);
    for (var i = 0; i < keys.length; i++) {
      if (keys[i].length != 32) {
        throw InvalidArgumentsException(
          '$label[$i] must be exactly 32 bytes (got ${keys[i].length})',
        );
      }
      view.setRange(i * 32, (i + 1) * 32, keys[i]);
    }
    return ptr;
  }
}
