/*
 * Copyright contributors to Hyperledger Besu.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on
 * an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package org.hyperledger.besu.evm.precompile;

import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.evm.frame.ExceptionalHaltReason;
import org.hyperledger.besu.evm.frame.MessageFrame;
import org.hyperledger.besu.evm.gascalculator.GasCalculator;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.X509EncodedKeySpec;
import java.util.Optional;
import javax.annotation.Nonnull;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;

/** Verifies Ed25519 signatures for ClawNet at precompile address 0x0100. */
public class Ed25519VerifyPrecompiledContract extends AbstractPrecompiledContract {
  public static final Address ADDRESS =
      Address.fromHexString("0x0000000000000000000000000000000000000100");

  private static final int INPUT_LENGTH = 128;
  private static final int MESSAGE_LENGTH = 32;
  private static final int SIGNATURE_LENGTH = 64;
  private static final int PUBLIC_KEY_LENGTH = 32;
  private static final int GAS_COST = 5000;

  private static final Bytes RAW_ED25519_PUBLIC_KEY_PREFIX =
      Bytes.fromHexString("0x302a300506032b6570032100");
  private static final Bytes SUCCESS = Bytes32.leftPad(Bytes.of(1));
  private static final Bytes FAILURE = Bytes32.ZERO;

  public Ed25519VerifyPrecompiledContract(final GasCalculator gasCalculator) {
    super("Ed25519Verify", gasCalculator);
  }

  @Override
  public long gasRequirement(final Bytes input) {
    return GAS_COST;
  }

  @Nonnull
  @Override
  public PrecompileContractResult computePrecompile(
      final Bytes input, @Nonnull final MessageFrame messageFrame) {
    if (input.size() != INPUT_LENGTH) {
      return PrecompileContractResult.halt(
          null, Optional.of(ExceptionalHaltReason.PRECOMPILE_ERROR));
    }

    final Bytes message = input.slice(0, MESSAGE_LENGTH);
    final Bytes signatureBytes = input.slice(MESSAGE_LENGTH, SIGNATURE_LENGTH);
    final Bytes publicKeyBytes = input.slice(MESSAGE_LENGTH + SIGNATURE_LENGTH, PUBLIC_KEY_LENGTH);

    try {
      final Signature signature = Signature.getInstance("Ed25519");
      signature.initVerify(decodePublicKey(publicKeyBytes));
      signature.update(message.toArrayUnsafe());
      return PrecompileContractResult.success(
          signature.verify(signatureBytes.toArrayUnsafe()) ? SUCCESS : FAILURE);
    } catch (final InvalidKeySpecException | java.security.InvalidKeyException e) {
      return PrecompileContractResult.success(FAILURE);
    } catch (final GeneralSecurityException e) {
      return PrecompileContractResult.halt(
          null, Optional.of(ExceptionalHaltReason.PRECOMPILE_ERROR));
    }
  }

  private static PublicKey decodePublicKey(final Bytes rawPublicKey)
      throws GeneralSecurityException {
    final KeyFactory keyFactory = KeyFactory.getInstance("Ed25519");
    return keyFactory.generatePublic(
        new X509EncodedKeySpec(
            Bytes.concatenate(RAW_ED25519_PUBLIC_KEY_PREFIX, rawPublicKey).toArrayUnsafe()));
  }
}