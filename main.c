#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <TargetConditionals.h>
#include <unistd.h>

#include <choma/MachO.h>
#include <choma/FAT.h>
#include <choma/MemoryStream.h>
#include <choma/FileStream.h>
#include <choma/Host.h>
#include <choma/CSBlob.h>
#include <choma/CodeDirectory.h>

#include "CoreTrust.h"

char *get_argument_value(int argc, char *argv[], const char *flag) {
  for (int i = 0; i < argc; i++) {
    if (!strcmp(argv[i], flag)) {
      if (i + 1 < argc) {
        return argv[i + 1];
      }
    }
  }
  return NULL;
}

bool argument_exists(int argc, char *argv[], const char *flag) {
  for (int i = 0; i < argc; i++) {
    if (!strcmp(argv[i], flag)) {
      return true;
    }
  }
  return false;
}

char *extract_preferred_slice(const char *fatPath)
{
    FAT *fat = fat_init_from_path(fatPath);
    if (!fat) return NULL;
    MachO *macho = fat_find_preferred_slice(fat);

#if TARGET_OS_MAC && !TARGET_OS_IPHONE
    if (!macho) {
        // Check for arm64v8 first
        macho = fat_find_slice(fat, CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_V8);
        if (!macho) {
            // If that fails, check for regular arm64
            macho = fat_find_slice(fat, CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL);
            if (!macho) {
                // If that fails, check for arm64e with ABI v2
                macho = fat_find_slice(fat, CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E | CPU_SUBTYPE_ARM64E_ABI_V2);
                if (!macho) {
                    // If that fails, check for arm64e
                    macho = fat_find_slice(fat, CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E);
                    if (!macho) {
                        fat_free(fat);
                        return NULL;
                    }
                }
            }
        }
    }
#else
    if (!macho) {
        fat_free(fat);
        return NULL;
    }
#endif // TARGET_OS_MAC && !TARGET_OS_IPHONE

    if (macho->machHeader.filetype == MH_OBJECT) {
        printf("Error: MachO is an object file, please use a MachO executable or dynamic library!\n");
        fat_free(fat);
        return NULL;
    }

    if (macho->machHeader.filetype == MH_DSYM) {
        printf("Error: MachO is a dSYM file, please use a MachO executable or dynamic library!\n");
        fat_free(fat);
        return NULL;
    }
    
    char *temp = strdup("/tmp/XXXXXX");
    int fd = mkstemp(temp);

    MemoryStream *outStream = file_stream_init_from_path(temp, 0, 0, FILE_STREAM_FLAG_WRITABLE | FILE_STREAM_FLAG_AUTO_EXPAND);
    MemoryStream *machoStream = macho_get_stream(macho);
    memory_stream_copy_data(machoStream, 0, outStream, 0, memory_stream_get_size(machoStream));

    fat_free(fat);
    memory_stream_free(outStream);
    close(fd);
    return temp;
}

void print_usage(const char *self) {
  printf("Options: \n");
  printf("\t-i: input file (repeat to validate multiple binaries)\n");
  printf("\t-c: input CMS\n");
  printf("\t-C: input code directory\n");
  printf("\t-h: print this help message\n");
  printf("Examples:\n");
  printf("\t%s -i <path to input binary>\n", self);
  printf("\t%s -i <first binary> -i <second binary>\n", self);
  printf("\t%s -c <path to CMS data> -C <path to code directory>\n", self);
  exit(-1);
}

int evaluate_code_signature(CT_uint8_t *cmsData, CT_size_t cmsLen,
                            CT_uint8_t *codeDirectoryData,
                            CT_size_t codeDirectoryLen,
                            CS_DecodedSuperBlob *superblob) {
  const CT_uint8_t *leafCert = NULL;
  CT_size_t leafCertLen = 0;
  CoreTrustPolicyFlags policyFlags = 0;
  CoreTrustDigestType cmsDigestType = 0;
  CoreTrustDigestType hashAgilityDigestType = 0;
  const CT_uint8_t *digestData = NULL;
  CT_size_t digestLen = 0;

  CT_int result = CTEvaluateAMFICodeSignatureCMS(
      cmsData, cmsLen, codeDirectoryData, codeDirectoryLen, false, &leafCert,
      &leafCertLen, &policyFlags, &cmsDigestType, &hashAgilityDigestType,
      &digestData, &digestLen);

  if (result != 0) {
    printf("Error: CTEvaluateAMFICodeSignatureCMS returned 0x%x.\n", result);
    return -1;
  }

  if (policyFlags == 0) {
    printf("CoreTrust evaluation was successful, but there were no matching "
           "policies found for the certificate.\n");
    return 0;
  }

  printf("CoreTrust evaluation was successful!\n");
  printPolicyInformation(policyFlags);

  if (hashAgilityDigestType != 0) {
    printf("CMS uses Apple Hash Agility V2, chosen hash type is ");
    printDigestType(hashAgilityDigestType);
    printf(".\n");
  } else if (digestLen != 0) {
    printf("CMS uses Apple Hash Agility v1.\n");
  } else {
    printf("CMS does not use Apple Hash Agility!\n");
    return 0;
  }

  printf("AMFI will expect CD hash of ");
  printDigestType(cmsDigestType);
  printf(" code directory to be ");
  for (CT_size_t i = 0; i < digestLen; i++) {
    printf("%02x", digestData[i]);
  }
  printf(".\n");

  if (superblob) {
    void *cdhashOut = malloc(CS_CDHASH_LEN);
    csd_superblob_calculate_best_cdhash(superblob, cdhashOut);
    if (memcmp(cdhashOut, digestData, CS_CDHASH_LEN) == 0) {
      printf("CD hash matches the expected hash.\n");
    } else {
      printf("CD hash does not match the expected hash.\n");
    }
    free(cdhashOut);
  }

  return 0;
}

void* get_file_data(const char* filename, size_t *sizeOut) {
  FILE *file = fopen(filename, "r");
  if (file == NULL) {
    fprintf(stderr, "Error opening file: %s\n", filename);
    return NULL;
  }

  fseek(file, 0, SEEK_END);
  long file_size = ftell(file);
  fseek(file, 0, SEEK_SET);

  void *data = malloc(file_size);
  if (data == NULL) {
    fclose(file);
    return NULL;
  }

  size_t bytes_read = fread(data, 1, file_size, file);
  if (bytes_read != file_size) {
    fprintf(stderr, "Error reading file: %s\n", filename);
    fclose(file);
    free(data);
    return NULL;
  }

  *sizeOut = bytes_read;
  fclose(file);
  return data;
}

int validate_binary(const char *inputPath) {
  printf("Validating %s\n", inputPath);
  char *preferredSlice = extract_preferred_slice(inputPath);
  if (!preferredSlice) {
    printf("Error: failed to extract preferred slice from %s!\n", inputPath);
    return -1;
  }

  int result = -1;
  MachO *macho = macho_init_for_writing(preferredSlice);
  CS_SuperBlob *superblob = NULL;
  CS_DecodedSuperBlob *decodedSuperblob = NULL;
  uint8_t *sigBlob = NULL;
  uint8_t *codeDirectoryBlob = NULL;

  if (!macho) {
    printf("Error: failed to open extracted slice from %s!\n", inputPath);
    goto cleanup;
  }

  superblob = macho_read_code_signature(macho);
  if (!superblob) {
    printf("Error: no code signature found in %s, please fake-sign the binary at minimum before running the bypass.\n", inputPath);
    goto cleanup;
  }

  decodedSuperblob = csd_superblob_decode(superblob);
  if (!decodedSuperblob) {
    printf("Error: failed to decode code signature for %s!\n", inputPath);
    goto cleanup;
  }

  CS_DecodedBlob *signatureBlob = csd_superblob_find_blob(decodedSuperblob, CSSLOT_SIGNATURESLOT, NULL);
  if (!signatureBlob) {
    printf("Error: no signature blob found in %s!\n", inputPath);
    goto cleanup;
  }

  size_t sigBlobLen = csd_blob_get_size(signatureBlob) - 8;
  sigBlob = malloc(sigBlobLen);
  if (!sigBlob || csd_blob_read(signatureBlob, 8, sigBlobLen, sigBlob) != 0) {
    printf("Error: failed to read signature blob from %s!\n", inputPath);
    goto cleanup;
  }

  CS_DecodedBlob *codeDirectory = csd_superblob_find_blob(decodedSuperblob, CSSLOT_CODEDIRECTORY, NULL);
  if (!codeDirectory) {
    printf("Error: no code directory found in %s!\n", inputPath);
    goto cleanup;
  }

  size_t codeDirectoryBlobLen = csd_blob_get_size(codeDirectory);
  codeDirectoryBlob = malloc(codeDirectoryBlobLen);
  if (!codeDirectoryBlob || csd_blob_read(codeDirectory, 0, codeDirectoryBlobLen, codeDirectoryBlob) != 0) {
    printf("Error: failed to read code directory from %s!\n", inputPath);
    goto cleanup;
  }

  result = evaluate_code_signature(sigBlob, sigBlobLen, codeDirectoryBlob,
                   codeDirectoryBlobLen, decodedSuperblob);

cleanup:
  if (decodedSuperblob) {
    csd_superblob_free(decodedSuperblob);
  }
  free(superblob);
  if (macho) {
    macho_free(macho);
  }
  free(sigBlob);
  free(codeDirectoryBlob);
  unlink(preferredSlice);
  free(preferredSlice);
  return result;
}

int main(int argc, char *argv[]) {
  if (argument_exists(argc, argv, "-i")) {
    int result = 0;
    int binaryCount = 0;
    for (int i = 1; i < argc; i++) {
      if (strcmp(argv[i], "-i")) {
        continue;
      }
      if (i + 1 >= argc || argv[i + 1][0] == '-') {
        fprintf(stderr, "Error: -i requires a binary path.\n");
        return -1;
      }
      if (validate_binary(argv[++i]) != 0) {
        result = -1;
      }
      binaryCount++;
    }
    return binaryCount > 0 ? result : -1;
  }

  void *inputCMS = get_argument_value(argc, argv, "-c");
  void *inputCD = get_argument_value(argc, argv, "-C");
  if (!inputCMS || !inputCD) {
    print_usage(argv[0]);
  }

  size_t cmsSize, cdSize;
  void *cms = get_file_data(inputCMS, &cmsSize);
  void *cd = get_file_data(inputCD, &cdSize);
  if (!cms || !cd) {
    free(cms);
    free(cd);
    return -1;
  }

  int result = evaluate_code_signature(cms, cmsSize, cd, cdSize, NULL);
  free(cms);
  free(cd);
  return result;
}
