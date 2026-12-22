package org.codeberg.leonardobasso.sphincsplus.fors


import org.codeberg.leonardobasso.sphincsplus.hash.HashInterface
import org.codeberg.leonardobasso.sphincsplus.utils.classes.Address
import org.codeberg.leonardobasso.sphincsplus.utils.classes.Node

/**
 * FORS [..] is a few-time signature scheme
 *
 * the input to FORS is the output of a hash function
 *
 * @param n the length of a private key, public key, or signature element in bytes
 * @param k the number of private key sets, trees and indices computed from the input string.
 * @param a t = 2^a is the number of elements per private key set, number of leaves per hash tree and upper bound on the index values.
 *
 * @see org.codeberg.leonardobasso.sphincsplus.hypertree.Hypertree
 */
@OptIn(ExperimentalUnsignedTypes::class)
class FORS(val k: UInt, val a: Int, val n: UInt, val hash: HashInterface) {

    private val hashPRF = hash::hashPRF
    private val hashF = hash::hashF
    private val hashH = hash::hashH
    private val hashTl = hash::hashTl

    val t = 1u shl a

    /**
     * Generates the Secret Key for FORS
     *
     * a FORS private key is the single private seed SK.seed contained
     * in the SPHINCS+ private key *(Sphincs+ v3 pp 5.2)*
     *
     * @param SKSeed the secret key's seed
     * @param address a FORS Address
     * @param index the index of the Hypertree
     *
     * @return the secret key
     */
    fun skGen(SKSeed: UByteArray, PKSeed: UByteArray, address: Address, index: UInt): UByteArray {

        val skAddress = address.copyOf()
        skAddress.setTypeAndClear(6u)
        skAddress.setKeyPairAddress(address.getKeyPairAddress())

        skAddress.setTreeHeight(0u)
        skAddress.setTreeIndex(index)
        return hashPRF(SKSeed, PKSeed, skAddress)
    }

    /**
     *
     * computes the FORS hypertree
     *
     * @param SKSeed the secret key's seed
     * @param PKSeed the public key's seed
     * @param startIndex the start index, the leaf at index startIndex is a leftmost leaf of a sub-tree of height treeHeight. *(Sphincs+ v3 pp 5.3)*
     * @param treeHeight the height of the Hypertree
     * @param address a FORS address
     *
     * @return the root node of a tree of height treeHeight with the leftmost leaf
     * being the hash of the private key element at index startIndex *(Sphincs+ v3 pp 5.3)
     */
    private fun treehash(
        SKSeed: UByteArray, PKSeed: UByteArray, startIndex: UInt, treeHeight: UInt, address: Address
    ): UByteArray {

        val h = 1u shl treeHeight.toInt()

        require((startIndex % h) == 0u) { "startIndex % 2^treeHeight must be equal to 0" }

        val stack = ArrayDeque<Node>()
        val ni = n.toInt()
        val temp = UByteArray(ni * 2)

        for (i in 0u until h) {

            val sk = skGen(SKSeed, PKSeed, address, startIndex + i)
            address.setTreeHeight(0u)
            address.setTreeIndex(startIndex + i)
            var node = hashF(PKSeed, address, sk)

            address.setTreeHeight(1u)
            address.setTreeIndex(startIndex + i)
            while (stack.isNotEmpty() && stack.last().height == address.getTreeHeight()) {
                address.setTreeIndex(((address.getTreeIndex() - 1u) / 2u))

                stack.removeLast().value.copyInto(temp, 0)
                node.copyInto(temp, ni)
                node = hashH(PKSeed, address, temp)

                address.setTreeHeight(address.getTreeHeight() + 1u)
            }
            stack.add(Node(node, address.getTreeHeight()))
        }
        return stack.removeLast().value
    }

    /**
     * Converts a message to its indices
     *
     * @param message the message to convert
     *
     * @return the indices
     */
    private fun messageToIndices(message: UByteArray): UIntArray {

        var offset = 0
        val out = UIntArray(k.toInt())

        for (i in 0 until k.toInt()) {
            out[i] = 0u
            for (j in 0 until a) {
                out[i] = out[i] xor (((message[offset shr 3].toUInt() shr (offset and 0x7)) and 1u) shl j)
                offset++
            }
        }

        return out
    }

    /**
     * Generates the FORS Public Key
     *
     * @param SKSeed the Secret Key's seed
     * @param PKSeed the Public Key's seed
     * @param address a FORS Address
     *
     * @return the Public Key
     */
    fun pkGen(SKSeed: UByteArray, PKSeed: UByteArray, address: Address): UByteArray {
        val root = Array(k.toInt()) { ubyteArrayOf() }


        for (i in 0u until k) {
            root[i.toInt()] = treehash(SKSeed, PKSeed, i * t, a.toUInt(), address.copyOf())
        }

        val pkAddress = address.copyOf()
        pkAddress.setTypeAndClear(4u)
        pkAddress.setKeyPairAddress(address.getKeyPairAddress())
        return hashTl(PKSeed, pkAddress, root)
    }

    /**
     * sign function for FORS
     *
     * It contains k private key values, n-bytes each, and their associated authentication paths, log t n-byte values each. *(Sphincs+ v3 pp 5.5)*
     *
     * @param message the message to sign
     * @param PKSeed the private key's seed
     * @param SKSeed the secret key's seed
     * @param address a FORS address
     *
     * @return a mutable list of FORSElement serving as the sign
     * @see FORSElement
     */
    fun sign(
        message: UByteArray, PKSeed: UByteArray, SKSeed: UByteArray, address: Address
    ): ArrayList<FORSElement> {
        val index = messageToIndices(message)
        val signature = ArrayList<FORSElement>()


        for (i in 0 until k.toInt()) {
            val ui = i.toUInt()
            val auth = Array(a) { ubyteArrayOf() }

            address.setTreeHeight(0u)
            address.setTreeIndex(ui * t + index[i])
            val leaf = skGen(SKSeed, PKSeed, address, ui * t + index[i])

            for (j in 0 until a) {
                val s = (index[i] / (1u shl j)) xor 1u
                auth[j] = treehash(
                    SKSeed, PKSeed, ui * t + s * (1u shl j), j.toUInt(), address
                )
            }
            signature.add(FORSElement(leaf, auth))
        }
        return signature
    }

    /**
     * Gets publci key from signature
     *
     * @param signature the FORS signature
     * @param message the signed message
     * @param PKSeed the private key's seed
     * @param address a FORS Address
     *
     * @return the public key
     */
    fun pkFromSign(
        signature: ArrayList<FORSElement>, message: UByteArray, PKSeed: UByteArray, address: Address
    ): UByteArray {
        val index = messageToIndices(message)
        var node: UByteArray
        val root = Array(k.toInt()) { ubyteArrayOf() }

        val ni = n.toInt()
        val temp = UByteArray(ni * 2)

        val treeAddress = address.copyOf()
        val forsAddress = address.copyOf()
        forsAddress.setTypeAndClear(4u)

        for (i in 0 until k.toInt()) {
            val sk = signature[i].leaf

            treeAddress.setTreeHeight(0u)
            treeAddress.setTreeIndex(i.toUInt() * t + index[i])
            node = hashF(PKSeed, treeAddress, sk)

            val auth = signature[i].auth

            for (j in 0 until a) {
                treeAddress.setTreeHeight((j + 1).toUInt())
                if ((index[i] / (1u shl j) % 2u) == 0u) {
                    treeAddress.setTreeIndex(treeAddress.getTreeIndex() / 2u)
                    node.copyInto(temp, 0)
                    auth[j].copyInto(temp, ni)
                } else {
                    treeAddress.setTreeIndex((treeAddress.getTreeIndex() - 1u) / 2u)
                    auth[j].copyInto(temp, 0)
                    node.copyInto(temp, ni)
                }
                node = hashH(PKSeed, treeAddress, temp)
            }
            root[i] = node
        }

        forsAddress.setKeyPairAddress(address.getKeyPairAddress())
        return hashTl(PKSeed, forsAddress, root)
    }
}