/* Copyright (C) 2017 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using System;
using System.Collections.Generic;
using Cloudless.SMB.Utilities;

namespace Cloudless.SMB.SMB1
{
    public class Transaction2InterimResponse : TransactionInterimResponse
    {
        public Transaction2InterimResponse() : base()
        {
        }

        public Transaction2InterimResponse(byte[] buffer, int offset) : base(buffer, offset)
        {
        }

        public override CommandName CommandName
        {
            get
            {
                return CommandName.SMB_COM_TRANSACTION2;
            }
        }
    }
}
