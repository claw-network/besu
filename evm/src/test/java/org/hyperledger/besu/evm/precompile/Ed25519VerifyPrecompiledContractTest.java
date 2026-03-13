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

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

import org.hyperledger.besu.evm.frame.ExceptionalHaltReason;
import org.hyperledger.besu.evm.frame.MessageFrame;
import org.hyperledger.besu.evm.gascalculator.SpuriousDragonGasCalculator;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.Test;

class Ed25519VerifyPrecompiledContractTest {
  private static final Bytes MESSAGE =
      Bytes.fromHexString(
          "0x0303030303030303030303030303030303030303030303030303030303030303");
  private static final Bytes PUBLIC_KEY =
      Bytes.fromHexString(
          "0xea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c");
  private static final Bytes SIGNATURE =
      Bytes.fromHexString(
          "0x47d8693b0cafc1845decc1093ea317b814c9cad0bc02329d5765c3c95d96a54b3866f1c120b04579a8f5e9c1b0ac63db51561f2b7d1f64eb3c35dda329a4b004");
  private static final Bytes INVALID_SIGNATURE =
      Bytes.fromHexString(
          "0x47d8693b0cafc1845decc1093ea317b814c9cad0bc02329d5765c3c95d96a54b3866f1c120b04579a8f5e9c1b0ac63db51561f2b7d1f64eb3c35dda329a4b005");
  private static final Bytes WRONG_PUBLIC_KEY =
      Bytes.fromHexString(
          "0xea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22d");

  private final Ed25519VerifyPrecompiledContract contract =
      new Ed25519VerifyPrecompiledContract(new SpuriousDragonGasCalculator());
  private final MessageFrame messageFrame = mock(MessageFrame.class);

  @Test
  void verifiesValidSignature() {
    final PrecompiledContract.PrecompileContractResult result =
        contract.computePrecompile(input(MESSAGE, SIGNATURE, PUBLIC_KEY), messageFrame);

    assertThat(result.getState()).isEqualTo(MessageFrame.State.COMPLETED_SUCCESS);
    assertThat(result.getOutput()).isEqualTo(Bytes32.leftPad(Bytes.of(1)));
  }

  @Test
  void returnsFalseForTamperedSignature() {
    final PrecompiledContract.PrecompileContractResult result =
        contract.computePrecompile(input(MESSAGE, INVALID_SIGNATURE, PUBLIC_KEY), messageFrame);

    assertThat(result.getState()).isEqualTo(MessageFrame.State.COMPLETED_SUCCESS);
    assertThat(result.getOutput()).isEqualTo(Bytes32.ZERO);
  }

  @Test
  void returnsFalseForWrongPublicKey() {
    final PrecompiledContract.PrecompileContractResult result =
        contract.computePrecompile(input(MESSAGE, SIGNATURE, WRONG_PUBLIC_KEY), messageFrame);

    assertThat(result.getState()).isEqualTo(MessageFrame.State.COMPLETED_SUCCESS);
    assertThat(result.getOutput()).isEqualTo(Bytes32.ZERO);
  }

  @Test
  void haltsForWrongInputLength() {
    final PrecompiledContract.PrecompileContractResult result =
        contract.computePrecompile(Bytes.EMPTY, messageFrame);

    assertThat(result.getState()).isEqualTo(MessageFrame.State.EXCEPTIONAL_HALT);
    assertThat(result.getHaltReason()).contains(ExceptionalHaltReason.PRECOMPILE_ERROR);
  }

  @Test
  void returnsDeterministicResultsAcrossRepeatedCalls() {
    final Bytes input = input(MESSAGE, SIGNATURE, PUBLIC_KEY);

    final PrecompiledContract.PrecompileContractResult first =
        contract.computePrecompile(input, messageFrame);
    final PrecompiledContract.PrecompileContractResult second =
        contract.computePrecompile(input, messageFrame);

    assertThat(first.getState()).isEqualTo(MessageFrame.State.COMPLETED_SUCCESS);
    assertThat(second.getState()).isEqualTo(MessageFrame.State.COMPLETED_SUCCESS);
    assertThat(second.getOutput()).isEqualTo(first.getOutput());
  }

  @Test
  void chargesFixedGas() {
    assertThat(contract.gasRequirement(Bytes.EMPTY)).isEqualTo(5000L);
  }

  private static Bytes input(
      final Bytes message, final Bytes signature, final Bytes publicKey) {
    return Bytes.concatenate(message, signature, publicKey);
  }
}